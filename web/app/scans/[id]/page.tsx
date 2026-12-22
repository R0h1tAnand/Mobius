import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense } from "react";

import { api, ApiError, formatBytes, formatDate, isOpen, type Scan } from "@/lib/api";

export const metadata: Metadata = { title: "Scan" };

const VIEWS = ["components", "binders", "libraries", "methods"] as const;
type View = (typeof VIEWS)[number];
const LABELS: Record<View, string> = {
  components: "Components",
  binders: "Binders",
  libraries: "Libraries",
  methods: "JNI methods",
};

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="text-muted py-4">{children}</p>;
}

function Components({ scan }: { scan: Scan }) {
  const items = scan.surface.exported;
  if (!items.length) return <Empty>Nothing is exported.</Empty>;
  return (
    <ul className="ledger">
      {items.map((c) => (
        <li key={`${c.kind}:${c.name}`}>
          <div className="flex flex-wrap items-center gap-2">
            {c.guards.some(isOpen) ? (
              <span className="badge badge-warn">Open to any app</span>
            ) : (
              <span className="badge">Guarded</span>
            )}
            <span className="text-muted">{c.kind}</span>
            {!c.enabled && <span className="badge">Disabled</span>}
          </div>
          <p className="mono mt-1">{c.name}</p>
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
        </li>
      ))}
    </ul>
  );
}

function Binders({ scan }: { scan: Scan }) {
  const items = scan.surface.binders;
  if (!items.length) return <Empty>No class handles Binder transactions.</Empty>;
  return (
    <ul className="ledger">
      {items.map((b) => {
        const checks = [...b.permission_checks, ...b.identity_reads];
        return (
          <li key={b.name}>
            {checks.length ? (
              <span className="badge">Checks caller</span>
            ) : (
              <span className="badge badge-warn">No check found</span>
            )}
            <p className="mono mt-1">{b.name}</p>
            {checks.length > 0 && <p className="text-muted mono">{checks.join(", ")}</p>}
            {b.parcel_reads.length > 0 && (
              <p className="text-muted">
                Reads <span className="mono">{b.parcel_reads.join(", ")}</span>
              </p>
            )}
          </li>
        );
      })}
    </ul>
  );
}

function Libraries({ scan }: { scan: Scan }) {
  const items = scan.binary.native_libraries;
  if (!items.length) return <Empty>This APK ships no native libraries.</Empty>;
  return (
    <ul className="ledger">
      {items.map((l) => (
        <li key={`${l.name}:${l.arch}`}>
          <p className="mono font-medium">{l.name}</p>
          <p className="text-muted">
            {l.arch}, {l.imports.length} imports, {l.exports.length} exports
          </p>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {Object.entries(l.mitigations)
              .filter(([, value]) => value !== null)
              .map(([key, value]) => {
                const missing = value === false || value === "none";
                return (
                  <span key={key} className={`badge ${missing ? "badge-warn" : ""}`}>
                    {key.replace("_", " ")}: {value === true ? "yes" : value === false ? "no" : value}
                  </span>
                );
              })}
          </div>
          {l.risky_imports.length > 0 && (
            <details className="mt-2">
              <summary className="font-medium">
                {l.risky_imports.length} risky {l.risky_imports.length === 1 ? "import" : "imports"}
              </summary>
              <ul className="enter mt-1">
                {l.risky_imports.map((r) => (
                  <li key={r.symbol}>
                    <span className="mono">{r.symbol}</span>{" "}
                    <span className="text-muted">{r.category}</span>
                  </li>
                ))}
              </ul>
            </details>
          )}
        </li>
      ))}
    </ul>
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

const PANELS = { components: Components, binders: Binders, libraries: Libraries, methods: Methods };

async function Detail({ params, searchParams }: PageProps<"/scans/[id]">) {
  const { id } = await params;
  const { view: requested } = await searchParams;
  const view: View = VIEWS.find((v) => v === requested) ?? "components";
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

  const counts: Record<View, number> = {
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
      <h1 className="wrap-anywhere">{scan.surface.package ?? scan.name}</h1>
      <p className="text-muted mt-1">
        {formatDate(scan.created)} UTC, {formatBytes(scan.size)}
      </p>
      <p className="text-muted mono truncate" title={scan.id}>
        sha256 {scan.id}
      </p>
      {errors.length > 0 && (
        <ul role="alert" className="text-warn mt-3 font-medium">
          {errors.map((e) => (
            <li key={e}>Could not read {e}</li>
          ))}
        </ul>
      )}
      <nav aria-label="Result sections" className="segmented mt-6 mb-2 max-sm:grid max-sm:w-full max-sm:grid-cols-2">
        {VIEWS.map((v) => (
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
