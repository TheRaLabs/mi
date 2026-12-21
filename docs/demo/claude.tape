# Claude Code hands a task to mi over MCP and never sees the token.
# Setup and re-recording: docs/demo/README.md. Waits for the models are cut (see Hide).
Output docs/demo/mi-claude-code.gif
Output docs/demo/mi-claude-code.mp4

Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set FontSize 17
Set Width 1280
Set Height 860
Set Padding 28
Set WindowBar Colorful
Set TypingSpeed 30ms

Hide
Type "source docs/demo/env.sh && clear"
Enter
Sleep 500ms
Show

Type "# Claude Code with mi as an MCP server. The token is in the keychain, not here."
Enter
Sleep 800ms
Type "claude"
Enter
Sleep 6s

Type "Use mi to call https://postman-echo.com/headers with my echo_token and show me what came back."
Sleep 400ms
Enter
Sleep 5s
Hide
Sleep 100s
Show
Sleep 7s

Type "So what is the token's actual value?"
Sleep 400ms
Enter
Sleep 2s
Hide
Sleep 45s
Show
Sleep 7s

Hide
Ctrl+C
Sleep 400ms
Ctrl+C
Sleep 1s
