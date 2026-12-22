# Mobius

A research workbench for mobile OS vulnerability research, starting with Android
and covering Mach-O on the Apple side. It is not an app scanner: the aim is to
own the pipeline from binary triage through instrumentation and fuzzing to a
reproducible report.

## Setup

Requires [uv](https://docs.astral.sh/uv/) 0.14 or newer.

```bash
uv sync
uv run mobius doctor
uv run mobius analyze app.apk          # or a .so / Mach-O file
uv run mobius analyze app.apk --json
```

`analyze` reports each native library's imports, exports, mitigations and risky
imports, and matches `native` methods declared in DEX to the libraries that
export them. A method with no match is bound at runtime or not implemented.

```bash
uv run mobius surface app.apk
```

`surface` lists exported components with the permissions guarding them, and the
classes that handle Binder transactions with the caller checks found in them or
their subclasses. `!` marks something to read first: a component any app can
reach, or a handler with no check found. Calls into helper classes are not
followed, so it is a lead and not a finding.

## Instrumentation

`mobius trace` hooks Java methods, native exports and permission checks in an app
running on a rooted emulator. See [docs/emulator.md](docs/emulator.md).

## Fuzzing

`mobius fuzz` builds harnesses with ASan and UBSan, runs them on the host or an
emulator, and groups and minimises the crashes. See [docs/fuzzing.md](docs/fuzzing.md).

## Development

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy
```

## Roadmap

1. Foundation
2. Binary intelligence (APK, ELF, Mach-O)
3. IPC attack surface (Binder, AIDL, exported components)
4. Frida instrumentation
5. Fuzzing and crash triage
6. Vulnerability intelligence and reporting
7. Web dashboard (FastAPI, Next.js)

## Scope and ethics

Use Mobius only on software and devices you own or are authorised to test. No
third-party binaries, crash inputs or unreported findings belong in this
repository.
