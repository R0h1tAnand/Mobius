# Dashboard

A local web interface for APK analysis and vendor advisories. It needs Python
(through uv) and Node 20.9 or newer. Run both processes from the repository root:

```bash
uv sync --all-packages
uv run mobius-api
```

```bash
cd web && npm ci && npm run build && npm start
```

Then open <http://localhost:3000>. Scans and advisories are kept in `workspace/`.
The uploaded APK is deleted once it has been analysed.

Tracing and fuzzing need a device and stay in the CLI.

## Security

There is no login. Both servers listen on 127.0.0.1 and reject other host names.
Do not put them behind a public address.

## Design notes

- Neutrals and the accent share one hue. A warm hue is kept for exposure, always
  with words next to it.
- One left edge. Row highlights extend past it so text does not move.
- Anything read from a file is set in mono with slashed zeros.
- Motion uses transform, opacity and clip-path, and stops under reduced motion.

## Paths

A scan opens on the paths from exported components to dangerous calls. Pick a
path to highlight it in the graph and read its steps; on a phone the graph shows
only that path. Scans saved before this feature have to be uploaded again.

Flutter, React Native, Unity and .NET apps are flagged: their own code is not traced.
