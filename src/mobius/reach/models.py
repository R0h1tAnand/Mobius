"""Paths from an exported component to a dangerous call."""

from pydantic import BaseModel


class Node(BaseModel):
    id: str
    kind: str  # component, java, native or sink
    label: str
    context: str = ""


class Step(BaseModel):
    node: str
    via: str  # how this step was reached: entry, call, callback, tap, launch or jni


class ReachPath(BaseModel):
    component: str  # For a bridge, the class that exposes it.
    source: str = "app"  # app, webview, react or flutter: who can call the first step
    poc: list[str] = []
    open: bool
    needs_tap: bool = False  # Another app cannot drive it alone.
    fixed: bool = False  # The dangerous call is given a constant, so input cannot steer it.
    category: str
    severity: str  # high or medium
    steps: list[Step]


class ReachReport(BaseModel):
    nodes: list[Node]
    paths: list[ReachPath]
    unresolved_native_methods: int
    skipped_libraries: list[str]
    errors: list[str]
    frameworks: list[str] = []
