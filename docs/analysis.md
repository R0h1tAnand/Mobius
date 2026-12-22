# Static analysis and intelligence

## scan

Runs the manifest checks, the secret and URL search and reachability together.
Secrets are masked unless `--reveal` is given, so treat output made with it as
sensitive. `--fail-on` exits 1 when a finding is that severe, and 2 when the app
cannot be read. A path that needs a tap is reported as low severity.

In CI:

```yaml
- run: uv run mobius scan app-release.apk --sarif mobius.sarif --fail-on high
```

## compare

Lists findings, exported components and URLs that appear in only one of two
versions.

## IPA files

Checks App Transport Security, file sharing, URL schemes, `get-task-allow`, and
the main executable's PIE, stack canaries, ARC, encryption and risky imports.
Store downloads are encrypted and must be decrypted first.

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
A call whose string argument is a constant at every call site is marked as fixed,
listed last and reported as a note. Native calls are not checked this way.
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
