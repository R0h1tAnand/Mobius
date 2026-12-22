"use client";

import Link from "next/link";
import { useOptimistic, useState, useTransition } from "react";

import { Exposure } from "@/components/exposure";
import { deleteScan } from "@/lib/actions";
import { formatBytes, formatDate, type ScanSummary } from "@/lib/api";

function count(n: number, one: string, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`;
}

export function ScanList({ scans }: { scans: ScanSummary[] }) {
  // The row leaves at once; it returns if the server refuses the delete.
  const [shown, remove] = useOptimistic(scans, (list, id: string) =>
    list.filter((s) => s.id !== id),
  );
  const [confirming, setConfirming] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [, startTransition] = useTransition();

  function onDelete(id: string) {
    setConfirming(null);
    startTransition(async () => {
      remove(id);
      setError(await deleteScan(id));
    });
  }

  if (shown.length === 0) {
    return <p className="text-muted">No scans yet. Results appear here after your first APK.</p>;
  }

  return (
    <>
      {error && (
        <p role="alert" className="text-warn font-medium">
          Delete failed. {error}
        </p>
      )}
      <ul className="ledger">
        {shown.map((scan) => (
          <li key={scan.id} className="enter flex flex-wrap items-center gap-x-4 gap-y-2">
            <div className="min-w-0 flex-1 basis-64">
              <Link href={`/scans/${scan.id}`} className="row-link block truncate text-base font-semibold">
                {scan.name}
              </Link>
              <p className="text-muted mono truncate">{scan.package ?? "no package name"}</p>
              <p className="text-muted">
                {formatDate(scan.created)} UTC, {formatBytes(scan.size)},{" "}
                {scan.platform === "ios"
                  ? "iOS app"
                  : count(scan.libraries, "native library", "native libraries")}
              </p>
            </div>
            <div className="grid w-full gap-1.5 sm:w-64">
              {scan.high_findings > 0 && (
                <p className="miss text-[0.8125rem]">
                  {count(scan.high_findings, "high severity finding")}
                </p>
              )}
              {scan.open_paths > 0 && (
                <p className="miss text-[0.8125rem]">
                  {count(scan.open_paths, "path")} another app can trigger alone
                </p>
              )}
              {scan.tap_paths > 0 && (
                <p className="text-muted text-[0.8125rem]">
                  {count(scan.tap_paths, "path")} that {scan.tap_paths === 1 ? "needs" : "need"} a
                  tap
                </p>
              )}
              {scan.platform !== "ios" && (
                <>
                  <Exposure
                    label="components open"
                    open={scan.open_components}
                    total={scan.components}
                  />
                  <Exposure
                    label="binders unchecked"
                    open={scan.unchecked_binders}
                    total={scan.binders}
                  />
                </>
              )}
              {scan.risky_imports > 0 && (
                <p className="text-muted text-[0.8125rem]">
                  {count(scan.risky_imports, "risky native import")}
                </p>
              )}
            </div>
            {confirming === scan.id ? (
              <div className="flex gap-2">
                <button type="button" className="btn btn-danger" onClick={() => onDelete(scan.id)}>
                  Delete scan
                </button>
                <button type="button" className="btn" onClick={() => setConfirming(null)} autoFocus>
                  Keep
                </button>
              </div>
            ) : (
              <button
                type="button"
                className="btn btn-quiet max-sm:-ml-4"
                onClick={() => setConfirming(scan.id)}
                aria-label={`Delete ${scan.name}`}
              >
                Delete
              </button>
            )}
          </li>
        ))}
      </ul>
    </>
  );
}
