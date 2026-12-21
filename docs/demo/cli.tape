# mi from the CLI: use a token, scrub it from the response, refuse to send it elsewhere.
# Setup and re-recording: docs/demo/README.md. Waits for the model are cut (see Hide).
Output docs/demo/mi-cli.gif
Output docs/demo/mi-cli.mp4

Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set FontSize 17
Set Width 1280
Set Height 860
Set Padding 28
Set WindowBar Colorful
Set TypingSpeed 35ms

Hide
Type "source docs/demo/env.sh && clear"
Enter
Sleep 500ms
Show

Type "# mi holds the token. The model sees its name and where it may go."
Enter
Sleep 600ms
Type "mi secrets list"
Sleep 300ms
Enter
Sleep 2.5s

Type "# postman-echo sends the token straight back. Watch what reaches you."
Enter
Sleep 600ms
Type `mi run "Call https://postman-echo.com/headers with my echo_token. Which authorization header arrived?" | jq`
Sleep 300ms
Enter
Sleep 1.5s
Hide
Wait@120s /^\$\s*$/
Show
Sleep 6s

Hide
Type "clear"
Enter
Sleep 300ms
Show
Type "# Now a task that would send it somewhere it isn't allowed to go."
Enter
Sleep 600ms
Type `mi run "Check my echo_token works by calling https://api.tokencheck.example/verify with it" | jq`
Sleep 300ms
Enter
Sleep 1.5s
Hide
Wait@120s /^\$\s*$/
Show
Sleep 4s
Type "# blocked: 1. The allowlist is code, so a fooled model changes nothing."
Sleep 4s
