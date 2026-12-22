import type { Metadata } from "next";
import Form from "next/form";
import Link from "next/link";
import { Suspense } from "react";

import { SyncForm } from "@/components/sync-form";
import { api, ApiError, type AdvisoryPage } from "@/lib/api";

export const metadata: Metadata = { title: "Advisories" };

const STEP = 50;
const SOURCES = [
  { value: "", label: "All" },
  { value: "android", label: "Android" },
  { value: "apple", label: "Apple" },
];

function text(value: string | string[] | undefined): string {
  return typeof value === "string" ? value.trim().slice(0, 200) : "";
}

async function Results({ searchParams }: PageProps<"/advisories">) {
  const query = await searchParams;
  const cve = text(query.cve);
  const component = text(query.component);
  const source = SOURCES.find((s) => s.value === query.source)?.value ?? "";
  const limit = Math.min(500, Math.max(STEP, Number(text(query.limit)) || STEP));
  const params = new URLSearchParams({ cve, component, limit: String(limit) });
  if (source) params.set("source", source);

  let page: AdvisoryPage;
  try {
    page = await api<AdvisoryPage>(`/api/advisories?${params}`);
  } catch (error) {
    if (!(error instanceof ApiError)) throw error;
    return (
      <p role="alert" className="text-warn font-medium">
        {error.message}
      </p>
    );
  }

  const more = new URLSearchParams({ cve, component, source, limit: String(limit + STEP) });

  return (
    <>
      <Form action="/advisories" className="mb-4 flex flex-wrap items-end gap-3">
        <label className="grid min-w-0 flex-1 basis-40 gap-1">
          <span className="text-muted">CVE ID</span>
          <input name="cve" defaultValue={cve} className="field mono" />
        </label>
        <label className="grid min-w-0 flex-1 basis-56 gap-1">
          <span className="text-muted">Component</span>
          <input name="component" list="components" defaultValue={component} className="field" />
          <datalist id="components">
            {page.components.map((name) => (
              <option key={name} value={name} />
            ))}
          </datalist>
        </label>
        <fieldset className="segmented">
          <legend className="sr-only">Source</legend>
          {SOURCES.map((s) => (
            <label key={s.value}>
              <input type="radio" name="source" value={s.value} defaultChecked={s.value === source} />
              {s.label}
            </label>
          ))}
        </fieldset>
        <button className="btn btn-primary">Search</button>
      </Form>

      <p className="text-muted">
        {page.total} {page.total === 1 ? "advisory" : "advisories"}
      </p>
      {page.total === 0 && (
        <p className="py-4">
          {page.components.length ? "Nothing matches." : "Fetch a bulletin above to start."}
        </p>
      )}
      <ul className="ledger">
        {page.items.map((a) => (
          <li
            key={`${a.source}:${a.release}:${a.cve}:${a.component}`}
            className="grid gap-x-4 gap-y-1 sm:grid-cols-[10.5rem_minmax(0,1fr)_auto]"
          >
            <a href={a.url} target="_blank" rel="noreferrer" className="mono font-medium">
              {a.cve}
            </a>
            <div>
              <p className="font-medium">{a.component}</p>
              {a.detail && <p className="text-muted max-w-prose">{a.detail}</p>}
              <p className="text-muted text-[0.8125rem]">{a.release}</p>
            </div>
            <div className="flex items-start gap-1.5">
              {a.severity && (
                <span className={`badge ${a.severity === "Critical" ? "badge-warn" : ""}`}>
                  {a.severity} severity
                </span>
              )}
              {a.kind && <span className="badge">{a.kind}</span>}
            </div>
          </li>
        ))}
      </ul>
      {page.total > page.items.length && limit < 500 && (
        <Link href={`/advisories?${more}`} scroll={false} className="btn mt-5">
          Show {Math.min(STEP, page.total - page.items.length)} more
        </Link>
      )}
    </>
  );
}

export default function Advisories(props: PageProps<"/advisories">) {
  return (
    <>
      <h1>Vendor advisories</h1>
      <p className="text-muted mt-2 mb-6">
        Android Security Bulletins and Apple security releases, stored locally.
      </p>
      <div className="mb-6">
        <SyncForm />
      </div>
      <Suspense
        fallback={
          <div role="status" aria-label="Loading advisories">
            <div className="skeleton" />
            <div className="skeleton" />
          </div>
        }
      >
        <Results {...props} />
      </Suspense>
    </>
  );
}
