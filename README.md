<div align="center">

# Mobius

**Android vulnerability research, from APK to crash report.**

Static analysis, reachability, instrumentation, fuzzing and reporting,<br>
from the command line or a local dashboard.

![Platform](https://img.shields.io/badge/platform-Android-3DDC84?logo=android&logoColor=white)
![Python](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![Frida](https://img.shields.io/badge/instrumentation-Frida-EF6456)
![Fuzzing](https://img.shields.io/badge/fuzzing-libFuzzer%20%7C%20AFL%2B%2B-8A2BE2)
![Dashboard](https://img.shields.io/badge/dashboard-Next.js-000000?logo=nextdotjs&logoColor=white)

![Reachability graph of the DIVA practice app: a path from an exported activity through JNI to strcpy](docs/images/reachability.png)

</div>

## Features

| Command | What it does |
|---|---|
| `analyze` | Native library imports, exports, mitigations, risky imports and JNI mapping (APK, ELF, Mach-O) |
| `surface` | Exported components, their permissions, and Binder handlers with their caller checks |
| `reach` | Paths from exported components to dangerous Java and native calls |
| `trace` | Frida hooks on Java methods, native exports and permission checks |
| `fuzz` | libFuzzer and AFL++ harness builds, crash grouping and minimisation |
| `diff` | Functions changed between two builds of an ELF library |
| `intel` | Android Security Bulletins and Apple security releases, stored locally |
| `report` | Markdown crash report from triage results |

## Requirements

- Python 3.12 and [uv](https://docs.astral.sh/uv/) 0.14 or newer
- Dashboard: Node.js 20.9 or newer
- Tracing: a rooted Android emulator
- Fuzzing: Clang, plus the Android NDK for on-device runs

## Installation

```bash
git clone https://github.com/R0h1tAnand/Mobius.git
cd Mobius
uv sync --all-packages
uv run mobius doctor
```

## Usage

```bash
uv run mobius analyze app.apk
uv run mobius surface app.apk
uv run mobius reach app.apk
uv run mobius diff old/libfoo.so new/libfoo.so
uv run mobius intel android 2026-12
uv run mobius intel search --component system
```

`analyze`, `surface`, `reach` and `diff` accept `--json`.

### Dashboard

```bash
uv run mobius-api
```

In a second terminal:

```bash
cd web && npm ci && npm run build && npm start
```

Open <http://localhost:3000> and drop in an APK.

## Limitations

- Results are leads to verify, not confirmed vulnerabilities.
- Reachability does not follow reflection, indirect native calls or Jetpack
  Compose handlers. An empty result does not mean an app is safe.
- Dart, JavaScript, C# and other non-Java, non-native app code is not analysed.
- Native call graphs require x86_64 or ARM64 libraries.
- Split APKs and app bundles are not supported.

## Documentation

- [Static analysis and intelligence](docs/analysis.md)
- [Emulator setup and tracing](docs/emulator.md)
- [Fuzzing and reports](docs/fuzzing.md)
- [Dashboard](docs/dashboard.md)

## Development

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy
```

## Responsible use

Use Mobius only on software and devices you own or are authorised to test.
