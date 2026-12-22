"use client";

import { useActionState } from "react";

import { syncAdvisories } from "@/lib/actions";

export function SyncForm() {
  const [state, action, pending] = useActionState(syncAdvisories, null);
  return (
    <details className="border-line rounded-xl border px-4 py-3">
      <summary className="font-medium">Fetch new advisories</summary>
      <form action={action} className="enter mt-3 flex flex-wrap items-end gap-3">
        <label className="grid gap-1">
          <span className="text-muted">Android bulletin month</span>
          <input type="month" name="month" className="field" />
        </label>
        <button name="source" value="android" className="btn btn-primary" disabled={pending}>
          Fetch Android
        </button>
        <button name="source" value="apple" className="btn" disabled={pending}>
          Fetch latest Apple
        </button>
        <p role="status" className={state && !state.ok ? "text-warn basis-full" : "basis-full"}>
          {pending ? "Contacting the vendor" : state?.message}
        </p>
      </form>
    </details>
  );
}
