# Sourced, off camera, at the start of every tape (run vhs from the repo root).
export MI_HOME=${MI_DEMO_HOME:-/tmp/mi-demo}
export PATH="$PWD/.venv/bin:$PATH"
export PS1='$ '
# Claude Code as the tapes run it: only mi as an MCP server, no shell tools, no user
# settings or hooks, and mi's two tools allowed up front so no prompt interrupts the take.
claude() {
  command claude --restricted --strict-mcp-config --mcp-config "$MI_HOME/mcp.json" \
    --allowedTools mcp__mi__run_task mcp__mi__list_secrets "$@"
}
cd "$MI_HOME/project" || return
