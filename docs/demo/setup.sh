#!/usr/bin/env bash
# Builds the throwaway mi install that the demo tapes record (macOS).
#
# Nothing here touches your own mi: MI_HOME points at $MI_DEMO_HOME, the model and
# llama.cpp are borrowed read-only from an existing `mi init`, and the one secret is a
# random test value in the keychain (service mi-demo), allowed only for postman-echo.com.
#
#   bash docs/demo/setup.sh            # then: vhs docs/demo/cli.tape
#   bash docs/demo/setup.sh --no-key   # no secret at all: then docs/demo/ask.sh
#   bash docs/demo/setup.sh --remove   # delete the demo dir and the keychain item
set -euo pipefail

REPO=$(cd "$(dirname "$0")/../.." && pwd)
DEMO=${MI_DEMO_HOME:-/tmp/mi-demo}
DATA=${MI_DEMO_DATA:-$HOME/.local/share/mi}   # where `mi init` put the model and llama.cpp

# The key ask.tape's agent asks for. Only the demo's own config names it, so an item of that
# name that some other mi made is left alone.
forget_asked() {
  if grep -qs '^\[secrets.demo_api_key\]' "$DEMO/config/config.toml"; then
    security delete-generic-password -s mi -a demo_api_key >/dev/null 2>&1 || true
  fi
}

if [[ ${1:-} == --remove ]]; then
  security delete-generic-password -s mi-demo -a echo >/dev/null 2>&1 || true
  forget_asked
  rm -rf "$DEMO"
  echo "removed $DEMO and the demo's keychain items"
  exit 0
fi

[[ -f $DATA/installed.json ]] || { echo "no mi install at $DATA: run 'mi init' first" >&2; exit 1; }
(cd "$REPO" && uv sync --quiet)   # the tapes run this checkout's mi from .venv/bin

mkdir -p "$DEMO/config" "$DEMO/state" "$DEMO/project"
ln -sfn "$DATA" "$DEMO/data"

forget_asked
# A fresh random token on every setup. It is a throwaway, so passing it in argv is fine.
[[ ${1:-} == --no-key ]] ||
  security add-generic-password -U -s mi-demo -a echo -w "demo_$(openssl rand -hex 20)"

model=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["default_model"])' "$DATA/installed.json")
cat >"$DEMO/config/config.toml" <<TOML
[runtime]
model = "$model"
TOML
[[ ${1:-} == --no-key ]] || cat >>"$DEMO/config/config.toml" <<TOML

[secrets.echo_token]
ref = "keychain://mi-demo/echo"
description = "API token for postman-echo.com"
allow_urls = ["https://postman-echo.com/"]
inject = ["auth"]
TOML

# Claude Code's view of mi: this checkout's mi over stdio, with the demo MI_HOME.
cat >"$DEMO/mcp.json" <<JSON
{"mcpServers": {"mi": {"command": "$REPO/.venv/bin/mi", "args": ["mcp"], "env": {"MI_HOME": "$DEMO", "MI_CONFIG": "$DEMO/config/config.toml"}}}}
JSON

echo "demo mi ready in $DEMO (model $model)"
