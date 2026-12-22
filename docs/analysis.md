# Static analysis and intelligence

## analyze

Reports each native library's imports, exports, mitigations and risky imports,
and matches `native` methods declared in DEX to the libraries that export them.
A method with no match is bound at runtime or not implemented.

## surface

Lists exported components with the permissions guarding them, and the classes
that handle Binder transactions with the caller checks found in them or their
subclasses. `!` marks what to read first: a component any app can reach, or a
handler with no check found. Calls into helper classes are not followed.

## reach

Joins a Java call graph, component launches and callbacks, the JNI mapping and
each native library's own calls. Paths that wait for a tap rank below those
another app can trigger alone. A path does not show that attacker data arrives.
Launches by action string and methods bound with `RegisterNatives` are missed,
and packages under `androidx`, `kotlin` and `com.google` are not entered.

## diff

Compares ELF builds for x86_64 and ARM64, ignoring code that only moved.
Recompiling with different settings changes most functions, so compare builds
from the same toolchain.

## intel

```bash
uv run mobius intel android 2026-12    # one Android Security Bulletin
uv run mobius intel apple --limit 5    # newest Apple security releases
```

Advisories are stored in `workspace/mobius.db`.
