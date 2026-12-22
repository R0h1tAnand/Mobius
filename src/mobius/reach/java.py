"""An approximate Java call graph from DEX bytecode.

It follows direct and virtual calls, objects whose callbacks the framework will run,
and components launched by class. Reflection and launches by action string are missed.
"""

import re
from dataclasses import dataclass, field

from androguard.core.dex import DEX
from loguru import logger

logger.disable("androguard")

_INVOKE = re.compile(r"(L[^;\s]+;)->([\w$<>]+)(\(.*\)\S+)")
_CLASS_OPERAND = re.compile(r"(L[^;\s]+;)\s*$")
_ACC_NATIVE = 0x100
# Framework and support code that ships inside apps. Paths are not followed into it.
BUNDLED = re.compile(r"^L(android|androidx|com/google|kotlin|kotlinx|java|javax|okhttp3|okio)/")
# Methods the framework calls on an object the app hands to it.
CALLBACKS = {
    "onClick",
    "onLongClick",
    "onTouch",
    "onItemClick",
    "onMenuItemClick",
    "run",
    "call",
    "doInBackground",
    "onPostExecute",
    "handleMessage",
    "onReceive",
    "onResponse",
    "onPageFinished",
    "shouldOverrideUrlLoading",
}
_VIEW_HANDLER = "(Landroid/view/View;)V"
# Callbacks that wait for a person. The rest run on their own.
_TAPS = {"onClick", "onLongClick", "onTouch", "onItemClick", "onMenuItemClick"}


@dataclass
class Method:
    owner: str
    name: str
    descriptor: str
    native: bool = False
    calls: list[tuple[str, str, str]] = field(default_factory=list)
    creates: list[str] = field(default_factory=list)  # new-instance
    mentions: list[str] = field(default_factory=list)  # const-class

    @property
    def waits_for_tap(self) -> bool:
        return self.name in _TAPS or self.descriptor == _VIEW_HANDLER

    @property
    def key(self) -> str:
        return f"{self.owner}->{self.name}{self.descriptor}"


@dataclass
class Program:
    supers: dict[str, str] = field(default_factory=dict)
    methods: dict[str, dict[str, Method]] = field(default_factory=dict)  # by class
    children: dict[str, list[str]] = field(default_factory=dict)

    def load(self, dex: bytes) -> None:
        for cls in DEX(dex).get_classes():
            owner = str(cls.get_name())
            parent = str(cls.get_superclassname())
            self.supers[owner] = parent
            for base in [parent, *map(str, cls.get_interfaces())]:
                self.children.setdefault(base, []).append(owner)
            table = self.methods.setdefault(owner, {})
            for raw in cls.get_methods():
                descriptor = str(raw.get_descriptor()).replace(" ", "")
                method = Method(owner, str(raw.get_name()), descriptor)
                method.native = bool(raw.get_access_flags() & _ACC_NATIVE)
                table[method.name + descriptor] = method
                code = raw.get_code()
                if code is None:
                    continue
                for instruction in code.get_bc().get_instructions():
                    opcode, operands = instruction.get_name(), instruction.get_output()
                    if opcode.startswith("invoke"):
                        if match := _INVOKE.search(operands.replace(", ", "")):
                            method.calls.append(match.groups())  # type: ignore[arg-type]
                    elif opcode in {"new-instance", "const-class"} and (
                        match := _CLASS_OPERAND.search(operands)
                    ):
                        found = method.creates if opcode == "new-instance" else method.mentions
                        found.append(match.group(1))

    def resolve(self, owner: str, signature: str) -> Method | None:
        """Find the method a call to owner would run, looking up the superclasses."""
        seen: set[str] = set()
        while owner in self.methods and owner not in seen:  # A hostile DEX can loop.
            seen.add(owner)
            if method := self.methods[owner].get(signature):
                return method
            owner = self.supers.get(owner, "")
        return None

    def overrides(self, owner: str, signature: str, limit: int = 12) -> list[Method]:
        """Subclass or implementer versions of a method. Very wide hierarchies are skipped."""
        found: list[Method] = []
        seen = {owner}
        pending = list(self.children.get(owner, []))
        while pending:
            child = pending.pop()
            if child in seen:
                continue
            seen.add(child)
            pending.extend(self.children.get(child, []))
            if method := self.methods.get(child, {}).get(signature):
                found.append(method)
            if len(found) > limit:
                return []
        return found

    def callbacks(self, owner: str) -> list[Method]:
        """Methods of an object that run later without the app calling them."""
        return [
            m
            for m in self.methods.get(owner, {}).values()
            if m.name in CALLBACKS or m.descriptor == _VIEW_HANDLER
        ]
