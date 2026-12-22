"""Local HTTP API for the Mobius dashboard."""

import os

import uvicorn


def main() -> None:
    port = int(os.environ.get("MOBIUS_API_PORT", "8000"))
    # Loopback only: there is no authentication.
    uvicorn.run("mobius_api.app:app", host="127.0.0.1", port=port)
