#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v node >/dev/null 2>&1; then
  echo "[ERROR] Node.js 18 or newer is required to run VulnWatch." >&2
  exit 1
fi

NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
if [ "${NODE_MAJOR:-0}" -lt 18 ]; then
  echo "[ERROR] Detected Node.js v${NODE_MAJOR}. Node.js 18+ is required." >&2
  exit 1
fi

echo "Starting VulnWatch Vulnerability Monitor on http://localhost:${PORT:-3456} ..."
exec node server.js
