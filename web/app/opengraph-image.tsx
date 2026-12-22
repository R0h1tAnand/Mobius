import { ImageResponse } from "next/og";

export const alt = "Mobius: mobile vulnerability research workbench";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function Image() {
  return new ImageResponse(
    (
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          justifyContent: "center",
          width: "100%",
          height: "100%",
          padding: 96,
          background: "#0c1210",
          color: "#e6efeb",
        }}
      >
        <div style={{ fontSize: 96 }}>mobius</div>
        <div style={{ fontSize: 40, color: "#7fd1b0", marginTop: 24 }}>
          Exported components, Binder handlers and native code, on your machine.
        </div>
      </div>
    ),
    size,
  );
}
