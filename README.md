<div align="center">

<img src="docs/images/icon.svg" width="128" alt="">

# Mobius

**Mobile vulnerability research, from app package to verified finding.**

Static analysis, reachability, on-device verification, fuzzing and reporting,<br>
from the command line, CI or a local dashboard.

![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Platform](https://img.shields.io/badge/platform-Android%20%7C%20iOS%20static-3DDC84?logo=android&logoColor=white)
![Python](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![Frida](https://img.shields.io/badge/instrumentation-Frida-EF6456)
![Fuzzing](https://img.shields.io/badge/fuzzing-libFuzzer%20%7C%20AFL%2B%2B-8A2BE2)
![Dashboard](https://img.shields.io/badge/dashboard-Next.js-000000?logo=nextdotjs&logoColor=white)

![Reachability graph of the DIVA practice app: a path from an exported activity through JNI to strcpy](docs/images/reachability.png)

</div>

## Features

- **Reachability**: paths from exported components, and from WebView, React
  Native and Flutter bridge methods, to dangerous Java and native calls.
- **Verification**: starts each untapped path on a test device and reports
  whether the dangerous call actually runs.
- **Proof of concept**: `adb` commands and browsable deep links for each
  exported component.
- **CI ready**: SARIF output, severity gates and version-to-version comparison.

| Command | What it does |
|---|---|
| `scan` | All static checks: settings, secrets, endpoints and reachable code (APK, XAPK, APKS, IPA) |
| `compare` | New and fixed findings, exports and URLs between two versions |
| `verify` | Runs untapped paths on a device and reports which calls happen |
| `reach` | Reachability paths only |
| `surface` | Exported components, their permissions, and Binder handlers |
| `analyze` | Native library imports, exports, mitigations and JNI mapping |
| `trace` | Frida hooks on Java methods, native exports and permission checks |
| `fuzz` | libFuzzer and AFL++ harness builds, crash grouping and minimisation |
| `diff` | Functions changed between two builds of an ELF library |
| `intel` | Android Security Bulletins and Apple security releases |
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
uv run mobius scan app.apk
uv run mobius scan app.apk --sarif results.sarif --fail-on high
uv run mobius compare v1.apk v2.apk
uv run mobius reach app.xapk
```

With the app installed on a rooted emulator and
[frida-server running](docs/emulator.md):

```bash
uv run mobius verify app.apk --serial emulator-5554
```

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
- JavaScript, Dart and C# logic is not traced; only the bridge methods it can
  call, and the strings it contains, are examined.
- `verify` runs untapped, unguarded paths, and does not supply attacker input.
- iOS support is static checks on an IPA, tested on synthetic files only.
- App bundles (`.aab`) must be built into APKs first.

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

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems in Mobius as
described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)

## Responsible use

Use Mobius only on software and devices you own or are authorised to test.
