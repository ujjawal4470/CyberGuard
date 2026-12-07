"""
Entry point for running CyberGuard locally or with Gunicorn on Render.
"""

import os
import socket
from app import create_app

app = create_app()


def _is_port_free(host: str, port: int) -> bool:
    """Return True if the given host:port is available to bind."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


def _select_port(host: str, preferred_port: int) -> int:
    """Use preferred_port if free, otherwise fall back to 5051-5059 for local dev."""
    if os.environ.get("PORT"):
        return preferred_port

    if _is_port_free(host, preferred_port):
        return preferred_port

    for fallback in range(preferred_port + 1, preferred_port + 10):
        if _is_port_free(host, fallback):
            print(
                f"[CyberGuard] Port {preferred_port} is in use. "
                f"Starting on http://{host}:{fallback} instead."
            )
            return fallback

    return preferred_port


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    preferred_port = int(os.environ.get("PORT", 5050))
    port = _select_port(host, preferred_port)
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"

    print(f"[CyberGuard] Open in your browser: http://{host}:{port}")
    app.run(host=host, port=port, debug=debug_mode)
