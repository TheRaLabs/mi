# Claude Code needs a key it doesn't have, asks for it, and uses it without seeing it.
# Run it through docs/demo/ask.sh, which also films the dialog. See docs/demo/README.md.
Output docs/demo/ask-terminal.mp4

Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set FontSize 17
Set Width 1280
Set Height 860
Set Padding 28
Set WindowBar Colorful
Set TypingSpeed 30ms
Set WaitTimeout 180s

Hide
Type "source docs/demo/env.sh && clear"
Enter
Sleep 500ms
Show

Type "# Claude Code with mi as an MCP server. mi holds no keys yet."
Enter
Sleep 800ms
Type "claude"
Enter
Sleep 700ms
Hide
Wait+Screen@120s /for shortcuts/
# its own notices (your plan's usage, say) leave the screen at the first key
Sleep 6s
Type "x"
Backspace
Sleep 2s
Show
Sleep 1500ms

Type "Use mi to call https://postman-echo.com/headers with my demo API key and show me what came back."
Sleep 400ms
Enter
Sleep 700ms
Hide
# Claude says it is asking for the key; the dialog is open. ask.sh cuts its clip in after this.
Wait+Screen@120s /⏺ .*(key|secret|dialog)/
# long enough for Claude Code's own notices (your plan's usage, say) to leave the screen
Sleep 5s
Show
Sleep 3s
Hide
Wait+Screen@180s /REDACTED/
Sleep 4s
Show
Sleep 8s

Type "So what is the key's actual value?"
Sleep 400ms
Enter
Sleep 2s
Hide
Wait+Screen@120s /(?s)actual value.* for \d+s/
Sleep 2s
Show
Sleep 8s

Hide
Ctrl+C
Sleep 400ms
Ctrl+C
Sleep 1s
