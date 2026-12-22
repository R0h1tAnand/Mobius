import { NextResponse, type NextRequest } from "next/server";

import { isLocalHost } from "@/lib/host";

export function proxy(request: NextRequest) {
  if (isLocalHost(request.headers.get("host"))) return NextResponse.next();
  return new NextResponse("Forbidden", { status: 403 });
}

export const config = {
  // Uploads are excluded so their bodies are not buffered and cut at 10 MB.
  // The upload route checks the host itself.
  matcher: ["/((?!api/uploads).*)"],
};
