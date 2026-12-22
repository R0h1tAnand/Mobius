// Server side only: the browser never talks to the API except for uploads.
const API = process.env.MOBIUS_API_URL ?? "http://127.0.0.1:8000";

export type ScanSummary = {
  id: string;
  name: string;
  size: number;
  created: string;
  package: string | null;
  components: number;
  open_components: number;
  binders: number;
  unchecked_binders: number;
  libraries: number;
  risky_imports: number;
  open_paths: number;
  tap_paths: number;
  platform: "android" | "ios";
  findings: number;
  high_findings: number;
};

export type Guard = { access: string; permission: string | null; level: string | null };
export type Component = {
  kind: string;
  name: string;
  enabled: boolean;
  guards: Guard[];
};
export type Binder = {
  name: string;
  parcel_reads: string[];
  permission_checks: string[];
  identity_reads: string[];
};
export type Library = {
  name: string;
  arch: string;
  imports: string[];
  exports: string[];
  mitigations: Record<string, boolean | string | null>;
  risky_imports: { symbol: string; category: string }[];
};
export type NativeMethod = {
  class_name: string;
  method: string;
  descriptor: string;
  libraries: string[];
};
export type ReachNode = {
  id: string;
  kind: "component" | "java" | "native" | "sink";
  label: string;
  context: string;
};
export type ReachPath = {
  component: string;
  open: boolean;
  needs_tap: boolean;
  fixed?: boolean;
  source?: "app" | "webview" | "react" | "flutter";
  poc?: string[];
  category: string;
  severity: "high" | "medium";
  steps: { node: string; via: "entry" | "call" | "callback" | "tap" | "launch" | "jni" }[];
};
export type Reach = {
  nodes: ReachNode[];
  paths: ReachPath[];
  unresolved_native_methods: number;
  skipped_libraries: string[];
  errors: string[];
  frameworks?: string[];
};
export type Finding = {
  rule: string;
  severity: "high" | "medium" | "low" | "info";
  title: string;
  detail: string;
  location: string;
};
export type Scan = {
  id: string;
  name: string;
  size: number;
  created: string;
  reach: Reach | null;
  platform: "android" | "ios";
  package: string | null;
  findings: Finding[];
  urls: string[];
  binary: { native_libraries: Library[]; native_methods: NativeMethod[]; errors: string[] };
  surface: {
    package: string | null;
    exported: Component[];
    binders: Binder[];
    errors: string[];
  };
};
export type Advisory = {
  cve: string;
  source: "android" | "apple";
  release: string;
  component: string;
  severity: string | null;
  kind: string | null;
  detail: string | null;
  url: string;
};
export type AdvisoryPage = { total: number; items: Advisory[]; components: string[] };

export class ApiError extends Error {}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API}${path}`, { ...init, cache: "no-store" });
  } catch {
    throw new ApiError("The API is not running. Start it with: uv run mobius-api");
  }
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as { detail?: unknown } | null;
    const detail = typeof body?.detail === "string" ? body.detail : response.statusText;
    throw new ApiError(detail);
  }
  return (response.status === 204 ? undefined : await response.json()) as T;
}

export function isOpen(guard: Guard): boolean {
  return guard.level === null || guard.level === "normal" || guard.level === "dangerous";
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
}

export function formatDate(iso: string): string {
  return new Intl.DateTimeFormat("en-GB", {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: "UTC",
  }).format(new Date(iso));
}
