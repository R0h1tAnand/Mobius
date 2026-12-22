"""Calls worth reaching. A path to one is a lead to review, not a vulnerability."""

from mobius.binary.risky import CATEGORIES

_HIGH = {"unbounded copy", "command execution", "code loading", "script bridge"}

_JAVA = {
    "command execution": {("java.lang.Runtime", "exec"), ("java.lang.ProcessBuilder", "start")},
    "code loading": {
        ("dalvik.system.DexClassLoader", "<init>"),
        ("dalvik.system.PathClassLoader", "<init>"),
    },
    "script bridge": {("android.webkit.WebView", "addJavascriptInterface")},
    "web content": {
        ("android.webkit.WebView", "loadUrl"),
        ("android.webkit.WebView", "loadData"),
        ("android.webkit.WebView", "evaluateJavascript"),
    },
    "raw SQL": {
        ("android.database.sqlite.SQLiteDatabase", "rawQuery"),
        ("android.database.sqlite.SQLiteDatabase", "execSQL"),
    },
}
JAVA_SINKS = {call: category for category, calls in _JAVA.items() for call in calls}
NATIVE_SINKS = {s: category for category, symbols in CATEGORIES.items() for s in symbols}


def severity(category: str) -> str:
    return "high" if category in _HIGH else "medium"
