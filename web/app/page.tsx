import { Suspense } from "react";

import { ScanList } from "@/components/scan-list";
import { Upload } from "@/components/upload";
import { api, ApiError, type ScanSummary } from "@/lib/api";

async function Scans() {
  let scans: ScanSummary[];
  try {
    scans = await api<ScanSummary[]>("/api/scans");
  } catch (error) {
    if (!(error instanceof ApiError)) throw error;
    return (
      <p role="alert" className="text-warn font-medium">
        {error.message}
      </p>
    );
  }
  return <ScanList scans={scans} />;
}

export default function Home() {
  return (
    <>
      <h1>Find what an APK exposes</h1>
      <p className="text-muted mt-2 mb-6 max-w-prose">
        Exported components, Binder handlers without caller checks, native methods and risky imports.
      </p>
      <Upload />
      <h2 className="mt-10 mb-2">Scans</h2>
      <Suspense
        fallback={
          <div aria-label="Loading scans" role="status">
            <div className="skeleton" />
            <div className="skeleton" />
          </div>
        }
      >
        <Scans />
      </Suspense>
    </>
  );
}
