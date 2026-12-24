# Sourced, off camera, at the start of every tape (run vhs from the repo root).

# A take must look like a fresh terminal: drop what an enclosing Claude Code session
# exports (its session markers, its API proxy, its MCP settings).
for v in $(compgen -e | grep -E '^(CLAUDE|ANTHROPIC_BASE_URL$|MCP_)'); do unset "$v"; done

export MI_HOME=${MI_DEMO_HOME:-/tmp/mi-demo}
export MI_CONFIG="$MI_HOME/config/config.toml"   # MI_CONFIG beats MI_HOME: never inherit yours
export PATH="$PWD/.venv/bin:$PATH"
export PS1='$ '

# Claude Code as the tapes run it: only mi as an MCP server, no shell tools, no user
# settings or hooks, mi's tools allowed up front so no permission prompt interrupts
# the take, and short answers so each one fits on a screen.
claude() {
  command claude --restricted --permission-mode default --strict-mcp-config \
    --mcp-config "$MI_HOME/mcp.json" --allowedTools mcp__mi__run_task mcp__mi__list_secrets \
    mcp__mi__request_secret \
    --append-system-prompt "Keep every answer to two or three short sentences." "$@"
}
cd "$MI_HOME/project" || return
