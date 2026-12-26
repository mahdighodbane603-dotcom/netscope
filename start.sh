#!/bin/sh
# Starts all of NetScope: backend, database and dashboard.
# Options are passed on, for example: ./start.sh --demo
cd "$(dirname "$0")" || exit 1
if ! command -v uv >/dev/null 2>&1; then
    echo "NetScope needs uv, a small Python installer. Get it from:"
    echo "  https://docs.astral.sh/uv/getting-started/installation/"
    exit 1
fi
exec uv run --no-dev netscope "$@"
