import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense } from "react";

import { Exposure } from "@/components/exposure";
import { ReachGraph } from "@/components/reach-graph";
import {
  api,
  ApiError,
  type Binder,
  type Component,
  formatBytes,
  formatDate,
  isOpen,
  type Library,
  type Scan,
} from "@/lib/api";

import { ClassName } from "./names";

export const metadata: Metadata = { title: "Scan" };

const VIEWS = ["paths", "findings", "components", "binders", "libraries", "methods"] as const;
type View = (typeof VIEWS)[number];
const LABELS: Record<View, string> = {
  paths: "Paths",
  findings: "Findings",
  components: "Components",
  binders: "Binders",
  libraries: "Libraries",
  methods: "JNI methods",
};

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="text-muted py-4">{children}</p>;
}

function Group({ title, count, children }: GroupProps) {
  if (!count) return null;
  return (
    <section>
      <h2 className="group-title">
        {title} <span className="text-muted font-normal">{count}</span>
      </h2>
      <ul className="ledger">{children}</ul>
    </section>
  );
}
type GroupProps = { title: string; count: number; children: React.ReactNode };

function ComponentRow({ c }: { c: Component }) {
  return (
    <li className="entry">
      <span className="text-muted">{c.kind}</span>
      <div>
        <ClassName name={c.name} />
        {!c.enabled && <span className="badge">Disabled</span>}
        {c.guards.map((g) => (
          <p key={g.access} className="text-muted">
            {g.access}:{" "}
            {g.permission ? (
              <>
                <span className="mono">{g.permission}</span> ({g.level})
              </>
            ) : (
              "no permission required"
            )}
          </p>
        ))}
      </div>
    </li>
  );
}

function Paths({ scan }: { scan: Scan }) {
  const reach = scan.reach;
  if (!reach) {
    return <Empty>This scan predates path tracing. Upload the APK again to trace it.</Empty>;
  }
  return (
    <>
      {reach.frameworks?.length ? (
        <p className="miss mb-4 max-w-prose">
          Most of this app is written in {reach.frameworks.join(" and ")}, which is not traced.
          Paths start from its Java and native code, including the bridge methods it exposes.
        </p>
      ) : null}
      {reach.paths.length ? (
        <ReachGraph reach={reach} />
      ) : (
        <Empty>No path found from an exported component to a dangerous call.</Empty>
      )}
      <p className="text-muted mt-6 max-w-prose text-[0.8125rem]">
        A path is a lead to review: it does not show that attacker data arrives, and logins or
        other conditions can still block one marked as needing no tap. Reflection,
        launches by action string and indirect native calls are missed, so no path does not mean
        unreachable.
        {reach.unresolved_native_methods > 0 &&
          ` ${reach.unresolved_native_methods} native methods on the way had no exported symbol.`}
        {reach.skipped_libraries.length > 0 &&
          ` Not read, no ARM64 or x86_64 build: ${reach.skipped_libraries.join(", ")}.`}
      </p>
    </>
  );
}

const SEVERITIES = [
  ["high", "High"],
  ["medium", "Medium"],
  ["low", "Low"],
  ["info", "Notes"],
] as const;

function Findings({ scan }: { scan: Scan }) {
  return (
    <>
      {!scan.findings.length && (
        <Empty>No finding. Scans saved before findings were added need uploading again.</Empty>
      )}
      {SEVERITIES.map(([severity, title]) => {
        const items = scan.findings.filter((f) => f.severity === severity);
        return (
          <Group key={severity} title={title} count={items.length}>
            {items.map((f, i) => (
              <li key={`${f.rule}:${f.location}:${i}`} className="entry">
                <span className={severity === "high" ? "miss" : "text-muted"}>{title}</span>
                <div className="min-w-0">
                  <p className="font-medium">{f.title}</p>
                  <p className="mono wrap-anywhere">{f.detail}</p>
                  <p className="text-muted mono wrap-anywhere">{f.location}</p>
                </div>
              </li>
            ))}
          </Group>
        );
      })}
      {scan.urls.length > 0 && (
        <details className="mt-6">
          <summary className="group-title">
            URLs in the app <span className="text-muted font-normal">{scan.urls.length}</span>
          </summary>
          <ul className="ledger enter">
            {scan.urls.map((url) => (
              <li key={url} className="mono wrap-anywhere">
                {url}
              </li>
            ))}
          </ul>
        </details>
      )}
    </>
  );
}

function Components({ scan }: { scan: Scan }) {
  const items = scan.surface.exported;
  if (!items.length) return <Empty>Nothing is exported.</Empty>;
  const open = items.filter((c) => c.guards.some(isOpen));
  const guarded = items.filter((c) => !c.guards.some(isOpen));
  return (
    <>
      <Group title="Open to any app" count={open.length}>
        {open.map((c) => (
          <ComponentRow key={`${c.kind}:${c.name}`} c={c} />
        ))}
      </Group>
      <Group title="Guarded" count={guarded.length}>
        {guarded.map((c) => (
          <ComponentRow key={`${c.kind}:${c.name}`} c={c} />
        ))}
      </Group>
    </>
  );
}

// Stubs shipped by the platform support libraries, which every app carries.
const BUNDLED = /^(android\.support|androidx|com\.google)\./;

function checksOf(b: Binder) {
  return [...b.permission_checks, ...b.identity_reads];
}

function BinderRow({ b }: { b: Binder }) {
  const checks = checksOf(b);
  return (
    <li className="entry">
      <span className={checks.length ? "text-muted" : "miss"}>
        {checks.length ? "Checked" : "No check"}
      </span>
      <div>
        <ClassName name={b.name} />
        {checks.length > 0 && <p className="text-muted mono">{checks.join(", ")}</p>}
        {b.parcel_reads.length > 0 && (
          <p className="text-muted">
            Reads <span className="mono">{b.parcel_reads.join(", ")}</span>
          </p>
        )}
      </div>
    </li>
  );
}

function Binders({ scan }: { scan: Scan }) {
  const items = scan.surface.binders;
  if (!items.length) return <Empty>No class handles Binder transactions.</Empty>;
  const own = items.filter((b) => !BUNDLED.test(b.name));
  const bundled = items.filter((b) => BUNDLED.test(b.name));
  return (
    <>
      <Group title="This app's handlers" count={own.length}>
        {own.map((b) => (
          <BinderRow key={b.name} b={b} />
        ))}
      </Group>
      {bundled.length > 0 && (
        <details className="mt-6" open={!own.length}>
          <summary className="group-title">
            From bundled libraries{" "}
            <span className="text-muted font-normal">{bundled.length}</span>
          </summary>
          <ul className="ledger enter">
            {bundled.map((b) => (
              <BinderRow key={b.name} b={b} />
            ))}
          </ul>
        </details>
      )}
    </>
  );
}

const CHECKS = ["pie", "nx", "relro", "stack_canary", "fortify"];
const CHECK_LABELS = ["PIE", "NX", "RELRO", "Canary", "Fortify"];

function Mitigation({ value }: { value: boolean | string | null | undefined }) {
  if (value === null || value === undefined) return <span className="text-muted">n/a</span>;
  if (value === false || value === "none") return <span className="miss">no</span>;
  return <span>{value === true ? "yes" : value}</span>;
}

function Libraries({ scan }: { scan: Scan }) {
  const items = scan.binary.native_libraries;
  if (!items.length) return <Empty>This APK ships no native libraries.</Empty>;
  // One file is usually built for several CPUs, so compare the builds side by side.
  const byName = new Map<string, Library[]>();
  for (const library of items) {
    const name = library.name.split("/").pop() ?? library.name;
    byName.set(name, [...(byName.get(name) ?? []), library]);
  }
  return (
    <>
      {[...byName].map(([name, builds]) => {
        const risky = new Map(builds.flatMap((l) => l.risky_imports.map((r) => [r.symbol, r])));
        return (
          <section key={name}>
            <h2 className="group-title mono">{name}</h2>
            <table className="matrix">
              <thead>
                <tr>
                  <th scope="col">Architecture</th>
                  {CHECK_LABELS.map((label) => (
                    <th key={label} scope="col">
                      {label}
                    </th>
                  ))}
                  <th scope="col">Imports</th>
                </tr>
              </thead>
              <tbody>
                {builds.map((l) => (
                  <tr key={l.name}>
                    <td className="mono font-medium" title={l.name}>
                      {l.name.split("/").at(-2) ?? l.arch}
                    </td>
                    {CHECKS.map((key, i) => (
                      <td key={key} data-label={CHECK_LABELS[i]}>
                        <Mitigation value={l.mitigations[key]} />
                      </td>
                    ))}
                    <td data-label="Imports">{l.imports.length}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {risky.size > 0 && (
              <p className="mt-2 flex flex-wrap items-center gap-1.5">
                <span className="text-muted">Risky imports</span>
                {[...risky.values()].map((r) => (
                  <span key={r.symbol} className="badge mono" title={r.category}>
                    {r.symbol}
                  </span>
                ))}
              </p>
            )}
          </section>
        );
      })}
    </>
  );
}

function Methods({ scan }: { scan: Scan }) {
  const items = scan.binary.native_methods;
  if (!items.length) return <Empty>No Java class declares a native method.</Empty>;
  return (
    <ul className="ledger">
      {items.map((m) => (
        <li key={`${m.class_name}.${m.method}${m.descriptor}`}>
          <p className="mono">
            {m.class_name}.{m.method}
          </p>
          <p className="text-muted mono">{m.descriptor}</p>
          <p className="text-muted">
            {m.libraries.length ? (
              <span className="mono">{m.libraries.join(", ")}</span>
            ) : (
              "No exported symbol: bound at runtime, or not implemented."
            )}
          </p>
        </li>
      ))}
    </ul>
  );
}

const PANELS = { paths: Paths, findings: Findings, components: Components, binders: Binders, libraries: Libraries, methods: Methods };

async function Detail({ params, searchParams }: PageProps<"/scans/[id]">) {
  const { id } = await params;
  const { view: requested } = await searchParams;
  if (!/^[0-9a-f]{64}$/.test(id)) notFound();

  let scan: Scan;
  try {
    scan = await api<Scan>(`/api/scans/${id}`);
  } catch (error) {
    if (!(error instanceof ApiError)) throw error;
    if (error.message === "no such scan") notFound();
    return (
      <p role="alert" className="text-warn font-medium">
        {error.message}
      </p>
    );
  }

  const ios = scan.platform === "ios";
  const views: readonly View[] = ios ? ["findings"] : VIEWS;
  const view: View = views.find((v) => v === requested) ?? views[0];

  const counts: Record<View, number> = {
    findings: scan.findings?.length ?? 0,
    paths: scan.reach?.paths.length ?? 0,
    components: scan.surface.exported.length,
    binders: scan.surface.binders.length,
    libraries: scan.binary.native_libraries.length,
    methods: scan.binary.native_methods.length,
  };
  const errors = [...new Set([...scan.binary.errors, ...scan.surface.errors])];
  const Panel = PANELS[view];

  return (
    <>
      <nav aria-label="Breadcrumb" className="text-muted mb-2 flex min-w-0 gap-2">
        <Link href="/">Scans</Link>
        <span aria-hidden="true">/</span>
        <span aria-current="page" className="min-w-0 truncate">
          {scan.name}
        </span>
      </nav>
      <h1 className="wrap-anywhere">{scan.package ?? scan.surface.package ?? scan.name}</h1>
      <p className="text-muted mt-1">
        {formatDate(scan.created)} UTC, {formatBytes(scan.size)}
      </p>
      <p className="text-muted mono truncate" title={scan.id}>
        sha256 {scan.id}
      </p>
      <div hidden={ios} className="mt-5 grid gap-x-10 gap-y-3 sm:grid-cols-2">
        <Exposure
          label="components open to any app"
          open={scan.surface.exported.filter((c) => c.guards.some(isOpen)).length}
          total={counts.components}
        />
        <Exposure
          label="binders with no caller check"
          open={scan.surface.binders.filter((b) => !checksOf(b).length).length}
          total={counts.binders}
        />
      </div>
      {errors.length > 0 && (
        <ul role="alert" className="text-warn mt-3 font-medium">
          {errors.map((e) => (
            <li key={e}>Could not read {e}</li>
          ))}
        </ul>
      )}
      <nav aria-label="Result sections" className="segmented mt-6 mb-4 max-sm:grid max-sm:w-full max-sm:grid-cols-2">
        {views.map((v) => (
          <Link
            key={v}
            href={`/scans/${id}?view=${v}`}
            scroll={false}
            replace
            aria-current={v === view ? "true" : undefined}
          >
            {LABELS[v]} <span className="text-muted">{counts[v]}</span>
          </Link>
        ))}
      </nav>
      <div key={view} className="enter">
        <Panel scan={scan} />
      </div>
    </>
  );
}

export default function ScanPage(props: PageProps<"/scans/[id]">) {
  return (
    <Suspense
      fallback={
        <div role="status" aria-label="Loading scan">
          <div className="skeleton" />
          <div className="skeleton" />
          <div className="skeleton" />
        </div>
      }
    >
      <Detail {...props} />
    </Suspense>
  );
}
