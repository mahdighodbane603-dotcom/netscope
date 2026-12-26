"""Command line entry point: `netscope` or `python -m netscope`.

One process serves everything: REST API, WebSocket, database and frontend.
"""

from __future__ import annotations

import argparse
import secrets
import socket
import sys
import threading
import webbrowser
from itertools import chain, islice
from pathlib import Path

from netscope import __version__, container

HOST = "127.0.0.1"  # fixed on purpose: the dashboard is never offered to the network
CONTAINER_HOST = "0.0.0.0"  # inside a container, Docker decides who can reach the port


def main() -> int:
    parser = argparse.ArgumentParser(prog="netscope", description="Network traffic analyzer")
    parser.add_argument("--version", action="version", version=f"NetScope {__version__}")
    parser.add_argument("--port", type=int, default=8737)
    parser.add_argument("--demo", action="store_true", help="start with synthetic traffic")
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser window")
    parser.add_argument("--data-dir", type=Path, default=Path("data"), help="default: ./data")
    parser.add_argument(
        "--export-demo", type=Path, metavar="FILE", help="write ten demo minutes as PCAP and exit"
    )
    parser.add_argument(
        "--in-container", action="store_true",
        help="only for the Docker image: accept the connections that Docker forwards",
    )  # fmt: skip
    args = parser.parse_args()
    if args.in_container and not container.is_container():
        parser.error("--in-container works only inside a container.")
    container.own_network = args.in_container

    if args.export_demo:
        return _export_demo(args.export_demo)
    return _serve(args)


def _export_demo(path: Path) -> int:
    from netscope.sources.demo import CYCLE, DemoNetwork
    from netscope.sources.pcap import write_pcap

    fixed_start = 1_767_225_600  # 2026-01-01 00:00 UTC, so the file is reproducible
    frames = chain.from_iterable(islice(DemoNetwork(fixed_start).seconds(), CYCLE))
    path.parent.mkdir(parents=True, exist_ok=True)
    print(f"Wrote {write_pcap(path, frames)} packets to {path}")
    return 0


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    from netscope.api import create_app
    from netscope.db import DatabaseVersionError

    with socket.socket() as probe:
        if probe.connect_ex((HOST, args.port)) == 0:
            print(f"Port {args.port} is in use. Try --port {args.port + 1}.", file=sys.stderr)
            return 1

    token = secrets.token_urlsafe(32)
    try:
        app = create_app(args.data_dir, token)
    except DatabaseVersionError as error:
        print(error, file=sys.stderr)
        return 1
    if args.demo:
        app.state.manager.start_demo()

    # The part after "#" stays in the browser: it is not sent or logged anywhere.
    link = f"http://{HOST}:{args.port}/#token={token}"
    print(f"NetScope {__version__} is running. Open this link:\n\n  {link}\n", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    if not args.no_browser:
        threading.Timer(1, webbrowser.open, [link]).start()
    uvicorn.run(
        app,
        host=CONTAINER_HOST if args.in_container else HOST,
        port=args.port,
        log_level="warning",
        ws_max_size=4096,
        # The default loop on Windows prints tracebacks when a browser tab closes.
        loop="asyncio:SelectorEventLoop",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
