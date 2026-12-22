import { isLocalHost } from "@/lib/host";

const API = process.env.MOBIUS_API_URL ?? "http://127.0.0.1:8000";
const OCTETS = "application/octet-stream";

// Streams the APK to the API without holding it in memory. A rewrite cannot do
// this: Next.js buffers rewritten bodies and truncates them at 10 MB.
export async function POST(request: Request) {
  if (!isLocalHost(request.headers.get("host"))) {
    return new Response("Forbidden", { status: 403 });
  }
  // This type forces a preflight, so another site cannot post here.
  if (request.headers.get("content-type") !== OCTETS) {
    return Response.json({ detail: `content type must be ${OCTETS}` }, { status: 415 });
  }
  const filename = new URL(request.url).searchParams.get("filename") ?? "upload.apk";
  try {
    const response = await fetch(`${API}/api/uploads?filename=${encodeURIComponent(filename)}`, {
      method: "POST",
      headers: { "content-type": OCTETS },
      body: request.body,
      // Required by Node's fetch for a streamed body.
      duplex: "half",
    } as RequestInit);
    return new Response(response.body, {
      status: response.status,
      headers: { "content-type": response.headers.get("content-type") ?? "application/json" },
    });
  } catch {
    return Response.json(
      { detail: "The API did not answer. Check that mobius-api is running." },
      { status: 502 },
    );
  }
}
