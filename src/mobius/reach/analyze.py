"""Search from each exported component to the dangerous calls it can lead to."""

import re
import zipfile
from collections.abc import Iterator
from heapq import heappop, heappush
from pathlib import Path

from mobius.binary.jni import symbol_names
from mobius.core.archive import DEX_MEMBER, read_members
from mobius.core.bundle import merged_apk
from mobius.ipc.manifest import components as declared_components
from mobius.ipc.manifest import parse_manifest
from mobius.ipc.models import Component
from mobius.reach.java import BUNDLED, Method, Program
from mobius.reach.models import Node, ReachPath, ReachReport, Step
from mobius.reach.native import NativeLibrary, choose_libraries
from mobius.reach.poc import commands
from mobius.reach.sinks import JAVA_SINKS, NATIVE_SINKS, severity

_MANIFEST = re.compile(r"AndroidManifest\.xml")
_LIBRARY = re.compile(r"lib/[^/]+/[^/]+\.so")
_MAX_DEPTH = 30
_MAX_PATHS = 200

# What the framework calls on each kind of component.
_ENTRIES = {
    "activity": {"<init>", "onCreate", "onStart", "onResume", "onNewIntent", "onActivityResult"},
    "service": {"<init>", "onCreate", "onStart", "onStartCommand", "onBind", "onHandleIntent"},
    "receiver": {"<init>", "onReceive"},
    "provider": {"<init>", "onCreate", "query", "insert", "update", "delete", "call", "openFile"},
}


def _descriptor(name: str) -> str:
    return f"L{name.replace('.', '/')};"


def _java_name(descriptor: str) -> str:
    return descriptor[1:-1].replace("/", ".")


class _Graph:
    def __init__(self, program: Program, components: list[Component]) -> None:
        self.program = program
        self.libraries: list[NativeLibrary] = []
        self.components = {_descriptor(c.name): c for c in components}
        self.nodes: dict[str, Node] = {}
        self.unresolved: set[str] = set()
        self._edges: dict[str, list[tuple[str, str]]] = {}
        self.sinks: dict[str, str] = {}
        self.fixed: set[str] = set()

    def _node(self, node_id: str, kind: str, label: str, context: str = "") -> str:
        self.nodes.setdefault(node_id, Node(id=node_id, kind=kind, label=label, context=context))
        return node_id

    def _java(self, method: Method) -> str:
        owner = _java_name(method.owner)
        short = owner.rsplit(".", 1)[-1]
        return self._node(f"java:{method.key}", "java", f"{short}.{method.name}", owner)

    def _sink(self, caller: str, label: str, category: str) -> str:
        # One node per calling function, so that every call site gets its own path.
        node = self._node(f"sink:{label}@{caller}", "sink", label, category)
        self.sinks[node] = category
        return node

    def component_node(self, component: Component) -> str:
        short = component.name.rsplit(".", 1)[-1]
        return self._node(f"component:{component.name}", "component", short, component.name)

    def edges(self, node: str) -> list[tuple[str, str]]:
        if node not in self._edges:
            kind, _, rest = node.partition(":")
            if kind == "component":
                self._edges[node] = list(self._component_edges(rest))
            elif kind == "java":
                self._edges[node] = list(self._java_edges(rest))
            elif kind == "native":
                self._edges[node] = list(self._native_edges(rest))
            else:
                self._edges[node] = []
        return self._edges[node]

    def _component_edges(self, name: str) -> Iterator[tuple[str, str]]:
        owner = _descriptor(name)
        component = self.components[owner]
        kind = component.kind.removesuffix("-alias")
        entries = _ENTRIES.get(kind, set())
        for method in self._inherited(owner):
            if method.name in entries:
                yield self._java(method), "entry"
        for method in self.program.callbacks(owner):
            yield self._java(method), "tap" if method.waits_for_tap else "callback"

    def _inherited(self, owner: str) -> Iterator[Method]:
        """A class's methods plus those it takes from the app's own parent classes."""
        seen: set[str] = set()
        classes: set[str] = set()
        while owner in self.program.methods and owner not in classes:
            classes.add(owner)
            for signature, method in self.program.methods[owner].items():
                inherited_init = len(classes) > 1 and method.name == "<init>"
                if signature not in seen and not inherited_init:
                    seen.add(signature)
                    yield method
            owner = self.program.supers.get(owner, "")
            if BUNDLED.match(owner):
                return

    def _java_edges(self, key: str) -> Iterator[tuple[str, str]]:
        owner, _, signature = key.partition("->")
        method = self.program.methods.get(owner, {}).get(signature)
        if method is None:
            return
        if method.native:
            yield from self._jni_edges(method)
            return
        for target_owner, name, descriptor in method.calls:
            sink = JAVA_SINKS.get((_java_name(target_owner), name))
            if sink:
                label = f"{_java_name(target_owner).rsplit('.', 1)[-1]}.{name}"
                node = self._sink(key, label, sink)
                if (target_owner, name, descriptor) in method.fixed:
                    self.fixed.add(node)
                yield node, "call"
                continue
            if BUNDLED.match(target_owner):
                continue
            target = self.program.resolve(target_owner, name + descriptor)
            found = [target] if target else []
            if name != "<init>":
                found += self.program.overrides(target_owner, name + descriptor)
            for callee in found:
                if not BUNDLED.match(callee.owner):
                    yield self._java(callee), "call"
        for created in method.creates:
            if not BUNDLED.match(created) and created not in self.components:
                for callback in self.program.callbacks(created):
                    yield self._java(callback), "tap" if callback.waits_for_tap else "callback"
        for mentioned in [*method.mentions, *method.creates]:
            if mentioned != owner and mentioned in self.components:
                yield self.component_node(self.components[mentioned]), "launch"

    def _jni_edges(self, method: Method) -> Iterator[tuple[str, str]]:
        symbols = symbol_names(method.owner, method.name, method.descriptor)
        found = False
        for library in self.libraries:
            for symbol in symbols:
                if symbol in library.image.functions:
                    found = True
                    yield self._native(library, symbol), "jni"
        if not found:
            self.unresolved.add(method.key)

    def _native(self, library: NativeLibrary, function: str) -> str:
        label = function.removeprefix("Java_") if function.startswith("Java_") else function
        return self._node(f"native:{library.name}!{function}", "native", label, library.name)

    def _native_edges(self, key: str) -> Iterator[tuple[str, str]]:
        name, _, function = key.partition("!")
        for library in self.libraries:
            if library.name != name:
                continue
            for callee, local in library.callees(function):
                if local:
                    yield self._native(library, callee), "call"
                elif callee in NATIVE_SINKS:
                    yield self._sink(key, callee, NATIVE_SINKS[callee]), "call"

    def search(self, start: str, name: str) -> Iterator[ReachPath]:
        """Each sink gets the path from this start with the fewest taps, then steps."""
        parents: dict[str, tuple[str, str] | None] = {start: None}
        best = {start: (0, 0)}
        queue = [(0, 0, start)]
        done: set[str] = set()
        while queue:
            taps, depth, node = heappop(queue)
            if node in done:
                continue
            done.add(node)
            if node in self.sinks:
                steps: list[Step] = []
                current: str = node
                while (parent := parents[current]) is not None:
                    steps.append(Step(node=current, via=parent[1]))
                    current = parent[0]
                steps.append(Step(node=current, via="entry"))
                category = self.sinks[node]
                yield ReachPath(
                    component=name,
                    open=False,
                    needs_tap=taps > 0,
                    fixed=node in self.fixed,
                    category=category,
                    severity=severity(category),
                    steps=steps[::-1],
                )
                continue
            if depth >= _MAX_DEPTH:
                continue
            for target, via in self.edges(node):
                cost = (taps + (via == "tap"), depth + 1)
                if target not in best or cost < best[target]:
                    best[target] = cost
                    parents[target] = (node, via)
                    heappush(queue, (*cost, target))


# Toolkits whose apps keep their logic somewhere this does not read.
_FRAMEWORKS = {
    "libflutter.so": "Flutter (Dart)",
    "libreactnative.so": "React Native (JavaScript)",
    "libreactnativejni.so": "React Native (JavaScript)",
    "libil2cpp.so": "Unity (C#)",
    "libmonodroid.so": ".NET (C#)",
}


def _reading_order(path: ReachPath) -> tuple[bool, int, bool, int, str]:
    """Another app unaided, then a bridge, then with a tap, then behind a permission."""
    if path.source != "app":
        rank = 1
    elif not path.open:
        rank = 3
    else:
        rank = 2 if path.needs_tap else 0
    return path.fixed, rank, path.severity != "high", len(path.steps), path.component


def package_name(path: Path) -> str:
    with merged_apk(path) as source, zipfile.ZipFile(source) as apk:
        return str(parse_manifest(apk.read("AndroidManifest.xml")).get("package", ""))


def analyze_reach(path: Path) -> ReachReport:
    errors: list[str] = []
    program = Program()
    declared: list[tuple[Component, bool]] = []
    package = ""
    with merged_apk(path) as source, zipfile.ZipFile(source) as apk:
        for name, data in read_members(apk, _MANIFEST, errors):
            try:
                root = parse_manifest(data)
                package = root.get("package", "")
                declared = declared_components(root)
            except Exception as error:
                errors.append(f"{name}: {error}")
        for name, data in read_members(apk, DEX_MEMBER, errors):
            try:
                program.load(data)
            except Exception as error:
                errors.append(f"{name}: {error}")
        graph = _Graph(program, [component for component, _ in declared])
        chosen, skipped = choose_libraries([n for n in apk.namelist() if _LIBRARY.fullmatch(n)])
        files = {name.rsplit("/", 1)[-1] for name in apk.namelist()}
        frameworks = sorted({label for file, label in _FRAMEWORKS.items() if file in files})
        wanted = re.compile("|".join(map(re.escape, chosen)) or r"(?!)")
        for name, data in read_members(apk, wanted, errors):
            try:
                graph.libraries.append(NativeLibrary(data, name))
            except Exception as error:
                errors.append(f"{name}: {error}")

    # Paths start where something outside can get in; other code is reached from there.
    paths = []
    for component, exported in declared:
        if exported and component.enabled:
            for found in graph.search(graph.component_node(component), component.name):
                found.open = any(g.open for g in component.guards)
                found.poc = commands(component, package)
                paths.append(found)
    for method in program.bridges():
        for found in graph.search(graph._java(method), _java_name(method.owner)):
            found.source = method.bridge
            paths.append(found)
    paths.sort(key=_reading_order)
    paths = paths[:_MAX_PATHS]
    used = {step.node for p in paths for step in p.steps}
    return ReachReport(
        nodes=[n for n in graph.nodes.values() if n.id in used],
        paths=paths,
        unresolved_native_methods=len(graph.unresolved),
        skipped_libraries=skipped,
        errors=errors,
        frameworks=frameworks,
    )
