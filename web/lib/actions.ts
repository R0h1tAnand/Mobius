"use server";

// Server Functions are reachable by direct POST, so each one validates its input.
// There is no user to authorise: the dashboard only answers to this machine.

import { refresh } from "next/cache";

import { api, ApiError, type ScanSummary } from "./api";

export async function deleteScan(id: string): Promise<string | null> {
  if (!/^[0-9a-f]{64}$/.test(id)) return "That scan id is not valid.";
  try {
    await api(`/api/scans/${id}`, { method: "DELETE" });
  } catch (error) {
    if (error instanceof ApiError) return error.message;
    throw error;
  }
  refresh();
  return null;
}

export async function listScans(): Promise<ScanSummary[]> {
  return api<ScanSummary[]>("/api/scans").catch(() => []);
}

export type SyncState = { ok: boolean; message: string } | null;

export async function syncAdvisories(_: SyncState, form: FormData): Promise<SyncState> {
  const source = form.get("source") === "apple" ? "apple" : "android";
  const month = String(form.get("month") ?? "");
  if (source === "android" && !/^20\d\d-(0[1-9]|1[0-2])$/.test(month)) {
    return { ok: false, message: "Pick a bulletin month first." };
  }
  try {
    const result = await api<{ stored: number; errors: string[] }>("/api/advisories/sync", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ source, month }),
    });
    refresh();
    const failed = result.errors.length ? ` ${result.errors.length} releases failed.` : "";
    return { ok: !result.errors.length, message: `Stored ${result.stored} advisories.${failed}` };
  } catch (error) {
    if (error instanceof ApiError) return { ok: false, message: error.message };
    throw error;
  }
}
