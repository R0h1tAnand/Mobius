"""Binder transaction handlers found in DEX bytecode.

Checks are collected from a handler's own class and its subclasses, which is where AIDL
implementations live. Calls into helper classes are not followed, so a handler with no
listed check needs reading before anything is concluded.
"""

import re
from dataclasses import dataclass, field

from androguard.core.dex import DEX
from loguru import logger

from mobius.ipc.models import BinderClass

logger.disable("androguard")

_ON_TRANSACT = "(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z"
_CALL = re.compile(r"(L[^;\s]+;)->([\w$<>]+)\(")
_PERMISSION_CHECKS = {
    "checkCallingPermission",
    "checkCallingOrSelfPermission",
    "enforceCallingPermission",
    "enforceCallingOrSelfPermission",
    "checkPermission",
    "enforcePermission",
    "checkSignatures",
}
_IDENTITY_READS = {"getCallingUid", "getCallingPid"}


@dataclass
class ClassInfo:
    superclass: str
    interfaces: list[str]
    handles_transactions: bool = False
    parcel_reads: set[str] = field(default_factory=set)
    permission_checks: set[str] = field(default_factory=set)
    identity_reads: set[str] = field(default_factory=set)


def load_classes(dex: bytes) -> dict[str, ClassInfo]:
    classes = {}
    for cls in DEX(dex).get_classes():
        info = ClassInfo(str(cls.get_superclassname()), [str(i) for i in cls.get_interfaces()])
        for method in cls.get_methods():
            is_handler = (
                method.get_name() == "onTransact"
                and method.get_descriptor().replace(" ", "") == _ON_TRANSACT
            )
            info.handles_transactions |= is_handler
            code = method.get_code()
            if code is None:
                continue
            for instruction in code.get_bc().get_instructions():
                if not instruction.get_name().startswith("invoke"):
                    continue
                call = _CALL.search(instruction.get_output())
                if call is None:
                    continue
                owner, name = call.groups()
                if name in _PERMISSION_CHECKS:
                    info.permission_checks.add(name)
                elif name in _IDENTITY_READS:
                    info.identity_reads.add(name)
                elif (
                    is_handler
                    and owner == "Landroid/os/Parcel;"
                    and name.startswith(("read", "create"))
                ):
                    info.parcel_reads.add(name)
        classes[str(cls.get_name())] = info
    return classes


def _java_name(descriptor: str) -> str:
    return descriptor[1:-1].replace("/", ".")


def binder_classes(classes: dict[str, ClassInfo]) -> list[BinderClass]:
    children: dict[str, list[str]] = {}
    for name, info in classes.items():
        children.setdefault(info.superclass, []).append(name)

    found = []
    for name, info in sorted(classes.items()):
        if not info.handles_transactions:
            continue
        subclasses: list[str] = []
        pending = list(children.get(name, []))
        seen = {name}
        while pending:
            child = pending.pop()
            if child not in seen:  # A hostile DEX can declare a cycle.
                seen.add(child)
                subclasses.append(child)
                pending.extend(children.get(child, []))
        family = [info] + [classes[s] for s in subclasses]
        found.append(
            BinderClass(
                name=_java_name(name),
                interfaces=[_java_name(i) for i in info.interfaces],
                implementations=sorted(map(_java_name, subclasses)),
                parcel_reads=sorted(info.parcel_reads),
                permission_checks=sorted(set().union(*(c.permission_checks for c in family))),
                identity_reads=sorted(set().union(*(c.identity_reads for c in family))),
            )
        )
    return found
