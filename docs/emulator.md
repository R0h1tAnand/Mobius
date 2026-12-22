# Emulator setup

Instrumentation needs root, so use a **Google APIs** system image. Google Play
images refuse `adb root`.

```bash
sdkmanager "system-images;android-33;google_apis;x86_64"
avdmanager create avd -n mobius -k "system-images;android-33;google_apis;x86_64" -d pixel_5
emulator -avd mobius
```

Download the `frida-server` for `android-x86_64` from the
[Frida releases](https://github.com/frida/frida/releases). Its version must match
the `frida` package in `uv.lock`. Then install the agent dependencies and start
the server:

```bash
npm ci --prefix agents
uv run mobius frida-server path/to/frida-server --serial emulator-5554
```

## Verifying paths

Install the app, start `frida-server`, then:

```bash
uv run mobius verify app.apk --serial emulator-5554
```

`observed` means the call ran after the component was started, `startup` that it
had already run, and `not-observed` that it did not run while watched. A call
being observed does not prove that the path shown was the one taken.

## Tracing

```bash
uv run mobius trace com.example.app \
  --java com.example.app.Vault#unlock \
  --native 'libvault.so!Java_com_example_app_Vault_unlock' \
  --permissions --serial emulator-5554
```

Events are printed as JSON lines. Native arguments are raw register values, so
pair a JNI export with its Java method to see what was passed. Permission checks
are those made through the app's own context, not the ones system services make.
