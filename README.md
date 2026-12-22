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
```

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
