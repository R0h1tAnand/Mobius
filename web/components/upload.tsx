"use client";

import { useRouter } from "next/navigation";
import { useRef, useState } from "react";

type State =
  | { step: "idle"; error?: string }
  | { step: "sending"; name: string; percent: number }
  | { step: "analysing"; name: string };

export function Upload() {
  const router = useRouter();
  const input = useRef<HTMLInputElement>(null);
  const [state, setState] = useState<State>({ step: "idle" });
  const [over, setOver] = useState(false);
  const busy = state.step !== "idle";

  // XMLHttpRequest, because fetch cannot report upload progress.
  function send(file: File | undefined) {
    if (!file || busy) return;
    const request = new XMLHttpRequest();
    request.open("POST", `/api/uploads?filename=${encodeURIComponent(file.name)}`);
    request.setRequestHeader("content-type", "application/octet-stream");
    request.upload.onprogress = (event) => {
      const percent = event.lengthComputable ? Math.round((event.loaded / event.total) * 100) : 0;
      setState({ step: "sending", name: file.name, percent });
    };
    request.upload.onload = () => setState({ step: "analysing", name: file.name });
    request.onload = () => {
      let body: { id?: string; detail?: string } = {};
      try {
        body = JSON.parse(request.responseText);
      } catch {
        // A proxy error is plain text.
      }
      if (request.status === 200 && body.id) {
        router.push(`/scans/${body.id}`);
        setState({ step: "idle" });
      } else {
        const error = body.detail ?? "The API did not answer. Check that mobius-api is running.";
        setState({ step: "idle", error });
      }
    };
    request.onerror = () => setState({ step: "idle", error: "The upload was interrupted." });
    setState({ step: "sending", name: file.name, percent: 0 });
    request.send(file);
  }

  return (
    <div
      data-over={over}
      className="border-line data-[over=true]:border-accent data-[over=true]:bg-sunken rounded-xl border border-dashed p-6 transition-colors"
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        send(e.dataTransfer.files[0]);
      }}
    >
      <input
        ref={input}
        type="file"
        accept=".apk"
        className="sr-only"
        tabIndex={-1}
        aria-label="APK file"
        onChange={(e) => {
          send(e.target.files?.[0]);
          e.target.value = "";
        }}
      />
      <div className="flex flex-wrap items-center gap-x-5 gap-y-3">
        <button
          type="button"
          className="btn btn-primary"
          disabled={busy}
          onClick={() => input.current?.click()}
        >
          {busy && <span className="spinner" aria-hidden="true" />}
          {state.step === "sending"
            ? "Uploading"
            : state.step === "analysing"
              ? "Analysing"
              : "Choose APK"}
        </button>
        <p className={`text-muted min-w-0 flex-1 basis-52 ${busy ? "truncate" : ""}`} aria-live="polite">
          {state.step === "sending" && `${state.name}: ${state.percent}%`}
          {state.step === "analysing" && `${state.name}: reading components and native code`}
          {state.step === "idle" && "or drop one here. It never leaves this machine."}
        </p>
      </div>
      <progress
        className="accent-accent mt-4 h-1 w-full data-[idle=true]:invisible"
        data-idle={!busy}
        max={100}
        value={state.step === "sending" ? state.percent : undefined}
        aria-label="Upload progress"
      />
      {state.step === "idle" && state.error && (
        <p role="alert" className="text-warn font-medium">
          Scan failed. {state.error}
        </p>
      )}
    </div>
  );
}
