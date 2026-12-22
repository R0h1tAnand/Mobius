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
      className="dropzone"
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
        accept=".apk,.xapk,.apks,.apkm,.ipa"
        className="sr-only"
        tabIndex={-1}
        aria-label="App file"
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
          {busy ? (
            <span className="spinner" aria-hidden="true" />
          ) : (
            <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" className="nudge">
              <path
                d="M8 10.5v-8m0 0L4.75 5.750M8 2.5l3.25 3.25M2.5 10.5v2a1 1 0 0 0 1 1h9a1 1 0 0 0 1-1v-2"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          )}
          {state.step === "sending"
            ? "Uploading"
            : state.step === "analysing"
              ? "Analysing"
              : "Choose app"}
        </button>
        <p className={`text-muted min-w-0 flex-1 basis-52 ${busy ? "truncate" : ""}`} aria-live="polite">
          {state.step === "sending" && `${state.name}: ${state.percent}%`}
          {state.step === "analysing" && `${state.name}: reading code and settings`}
          {state.step === "idle" &&
            (over ? "Release to scan." : "or drop one here. It never leaves this machine.")}
        </p>
      </div>
      {/* Lies on the border, so showing it moves nothing. */}
      <progress
        className="rail"
        hidden={!busy}
        max={100}
        value={state.step === "sending" ? state.percent : undefined}
        aria-label="Upload progress"
      />
      {state.step === "idle" && state.error && (
        <p role="alert" className="text-warn mt-3 font-medium">
          Scan failed. {state.error}
        </p>
      )}
    </div>
  );
}
