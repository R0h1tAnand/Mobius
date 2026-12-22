"""Imports worth a closer look during triage.

An import is a lead, not a vulnerability: it says where to start reading.
"""

from mobius.binary.models import RiskyImport

CATEGORIES = {
    "unbounded copy": ("strcpy", "strcat", "stpcpy", "sprintf", "vsprintf", "gets"),
    "length-controlled copy": ("memcpy", "memmove", "strncpy", "strncat", "alloca"),
    "format parsing": ("sscanf", "fscanf", "scanf", "vsscanf"),
    "command execution": ("system", "popen", "execl", "execlp", "execv", "execve", "execvp"),
    "dynamic loading": ("dlopen", "dlsym"),
}

_BY_SYMBOL = {symbol: category for category, symbols in CATEGORIES.items() for symbol in symbols}


def find_risky(imports: list[str]) -> list[RiskyImport]:
    return [RiskyImport(symbol=s, category=_BY_SYMBOL[s]) for s in imports if s in _BY_SYMBOL]
