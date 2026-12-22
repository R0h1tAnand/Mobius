# Contributing

```bash
uv sync --all-packages
uv run pytest
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

For the dashboard, run `npm ci && npm run lint && npm run typecheck && npm run build`
in `web/`.

- One logical change per commit, with a message saying why.
- New behaviour comes with a test.
- Do not commit third-party apps, crash inputs, credentials or unreported
  findings. Build fixtures from source you can share.
