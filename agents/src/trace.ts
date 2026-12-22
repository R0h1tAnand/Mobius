import Java from "frida-java-bridge";

interface Config {
  java: { className: string; method: string | null }[];
  native: { library: string; symbol: string }[];
  permissions: boolean;
}

const MAX_TEXT = 200;
const PERMISSION_CHECKS = [
  "checkPermission",
  "checkCallingPermission",
  "checkCallingOrSelfPermission",
  "checkSelfPermission",
  "enforcePermission",
  "enforceCallingPermission",
  "enforceCallingOrSelfPermission",
];

function text(value: unknown): string {
  try {
    const result = String(value);
    return result.length > MAX_TEXT ? `${result.slice(0, MAX_TEXT)}...` : result;
  } catch {
    return "<unprintable>";
  }
}

function fail(target: string, error: unknown): void {
  send({ type: "error", target, message: text(error) });
}

function hookMethod(className: string, method: string, type: string): void {
  for (const overload of Java.use(className)[method].overloads) {
    overload.implementation = function (this: Java.Wrapper, ...args: unknown[]) {
      const event = { type, target: `${className}.${method}`, args: args.map(text) };
      try {
        const result = overload.apply(this, args);
        send({ ...event, result: text(result) });
        return result;
      } catch (error) {
        send({ ...event, threw: text(error) });
        throw error;
      }
    };
  }
  send({ type: "hooked", target: `${className}.${method}` });
}

function declaredMethods(className: string): string[] {
  const names: string[] = Java.use(className)
    .class.getDeclaredMethods()
    .map((method: Java.Wrapper) => String(method.getName()));
  return [...new Set(names)];
}

function hookJava(config: Config): void {
  Java.perform(() => {
    for (const { className, method } of config.java) {
      try {
        for (const name of method ? [method] : declaredMethods(className)) {
          hookMethod(className, name, "java");
        }
      } catch (error) {
        fail(className, error);
      }
    }
    if (!config.permissions) return;
    for (const name of PERMISSION_CHECKS) {
      try {
        hookMethod("android.app.ContextImpl", name, "permission");
      } catch (error) {
        fail(name, error);
      }
    }
  });
}

function hookNative(config: Config): void {
  const pending = [...config.native];
  // Libraries are usually loaded after spawn, so hook each one as it appears.
  Process.attachModuleObserver({
    onAdded(module) {
      for (let i = pending.length - 1; i >= 0; i--) {
        const { library, symbol } = pending[i];
        if (module.name !== library) continue;
        pending.splice(i, 1);
        const target = `${library}!${symbol}`;
        const address = module.findExportByName(symbol);
        if (address === null) {
          fail(target, "no such export");
          continue;
        }
        Interceptor.attach(address, {
          onEnter(args) {
            this.args = [0, 1, 2, 3].map((n) => args[n].toString());
          },
          onLeave(result) {
            send({ type: "native", target, args: this.args, result: result.toString() });
          },
        });
        send({ type: "hooked", target });
      }
    },
  });
}

rpc.exports = {
  start(config: Config) {
    hookNative(config);
    if (config.java.length > 0 || config.permissions) hookJava(config);
  },
};
