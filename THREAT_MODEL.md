# Threat model

mi exists so that an AI agent can *use* a secret without *seeing* it. This document
says what mi defends against, how, and what it does not. A guarantee that isn't listed
here isn't one.

## Assets

1. **Secret values**: tokens, passwords and personal details held in the user's password
   manager or OS keychain.
2. **Task data**: what the caller asked for and what tools returned, which can include
   personal data.
3. **The user's accounts**: what a secret can *do* (post, pay, delete) even if its value
   never leaks.

## Parties and trust

| Party | Trust | Why |
|---|---|---|
| The user, their machine, their OS account | Trusted | mi runs as the user. Anything with the user's privileges can read what mi can read. |
| Password managers and their CLIs (`op`, `bw`, `keepassxc-cli`, `pass`, keychains) | Trusted | They hold the secrets already. |
| A store's program (`[stores.command.*]`) | Trusted | The user names it, by its absolute path, and it holds the secrets already. |
| **The calling agent** (Claude, ChatGPT, Codex…) | **Semi-trusted** | It acts for the user, but it is a cloud model and may itself be prompt-injected. It must never receive a secret value. |
| A client (`mi clients add`): an agent in a container or a VM | Semi-trusted *with the keys listed for it* | The user put it there because they trust it less than an agent on this machine. It must learn nothing of the other keys, and reach nothing of this machine but mi. |
| **The local model** | **Untrusted** | It reads untrusted text (web pages, API responses, emails) and can be prompt-injected. A malicious or backdoored GGUF is also assumed possible. Every guarantee holds even if the model is hostile. |
| **Content from tools** (pages, API responses) | **Untrusted** | It is the main injection vector. |
| **Allowlisted destinations** (`allow_urls`) | Trusted *with that secret* | By configuring a URL, the user says this service may receive the secret. |
| A token server (`[secrets.*.exchange]`) | Trusted *with that key*, and with nothing else | It holds the key, or its public half. What it answers is untrusted. |
| Configured commands (`[commands.*]`) | Trusted *with their secrets* | Allowing a command delegates its secrets to that program. |
| An attached MCP server (`[mcp_servers.*]`) | Trusted *with its secrets* | As a command: it holds them, and what it answers can still have them in it. |
| Other local users, web pages in the user's browser, other machines | Untrusted | They must not reach mi's HTTP server or model runtime. |

## What mi guarantees, and how

**G1. A secret is only sent where its config allows, in the slot its config allows.**
Each secret has `allow_urls` (scheme, host, port and path prefix) and `inject` slots
(`auth`, `form`, `body`). Every outgoing request is checked in code before the secret is
fetched (`policy.py`): placeholders outside a permitted slot are rejected; secrets never
go in URLs (but for one whose own config says so, below), headers other than the auth header, or command arguments; secret-bearing
requests must use https (`insecure_http_hosts` is the testing exception); the host
is resolved once, each address is checked against private ranges, and the connection pinned to those that pass.
What a URL has after `#` is dropped before all of that, since it is never sent.
Redirects are followed by hand. A body survives only a 307/308 to the same origin, and
then every secret in it is re-checked against the new URL (a secret-bearing request is
never followed to another origin, even one its secret allows). Any other redirect becomes a body-less GET (HEAD stays HEAD): one
that still carries an auth secret is never followed to another origin; one whose
secrets were all in the dropped body may be, since it no longer carries any. No
secret-bearing request downgrades to http. A secret in a body is encoded for the type
the body declares (form-encoded or JSON; plain text as is), and refused in any other
type rather than sent raw. A body that declares no type but looks like form data or XML
is refused too, until it says what it is. A literal secret value
written by the model, in any encoding the scrubber knows, is allowed only where a
placeholder for it would be (its slot, its URLs). The first such hit ends the task.
Two exceptions keep this check from becoming an oracle or a trap: a hidden
low-entropy value (under ~40 bits, e.g. a PIN) is not checked at all, because the model
never saw it and answering a guess would let it enumerate; and a value mi registered
itself (an issued handle, a cookie) produces an error the model can recover from, not
the end of the task.

Where the `auth` slot puts a value is the config's word alone: a header, with fixed text before it
(`auth_prefix`), or a name in the URL's query (`auth = "query:NAME"`).

- **The writer of a request can't touch that place.** A request that already has the header, or the query name, is
  refused before a secret is fetched. Names are compared as the loosest server would: in any case, decoded, and
  without punctuation. So are two keys for one place.
- **A key in a URL is added as the request leaves** (`web._send`), percent-encoded. Every address mi keeps, shows,
  records or returns is the one without it. A redirect on the same site that repeats the key has it taken out, and
  added again only once the address passed the checks. An address that has it anywhere else isn't followed.
- **What mi can't do for a key in a URL** is keep it out of the logs of the site, and of a proxy or a CDN in front of
  it that ends the TLS. That is why only the user can add such a key: `request_secret` refuses it.
- **No header that steers a request can hold a key** (`Host`, `Content-Length` and their kind). And no request, with a
  key or without, may have a header that some servers take the path from (`X-Original-URL`, `X-Forwarded-Prefix`), since
  that would lead a key for one path to another. The list is of those we know: a server with one of its own isn't covered.

A key with an `exchange` is never sent by a request of an agent or of the model. The broker swaps it for a short-lived
token (`exchange.py`) and hands out only that, to every tool, a plugin's too. So all of the above is about the token.

- **The key goes to one address,** in a request that only the config writes: its URL, its method and where the key is. For a GitHub
  App or a Google service account even that server doesn't get the key, only a text signed with it that is good for nine minutes. Google's
  address is fixed, and the one in the key file isn't used. The request has the checks of any other (https, private
  addresses, pins, limits), follows no redirect and has no cookies.
- **It is mi's own request, so it widens nothing.** A key that may only GET is still swapped with a POST. That POST is in
  the record of uses, and opens neither that address nor that method to a task.
- **Nothing else can get the key:** `model_visible`, `form`, `body` and a command are config errors for it, and `direct` mode doesn't show it.
- **No token for a request that is refused.** The checks, the user's answer about each key, and the API's address come first.
- **What the token server answers is untrusted.** The token has to be one that a header can carry, and is refused if it has the key
  in it, or what was signed with it: sent on, it would give the API what only the token server may have. Of a refusal mi repeats
  the status, and a code from its own list of OAuth's six. Its description could hold the key, or orders for the agent.
- **A token server can't hide a request.** mi takes a token out of every dialog and of the record, so a token that is a piece of the next request would blank that out.
  One that could be guessed (under ~40 bits, so it may be a word) is refused, a new refresh token too. A request with its own token in its text, the one mi gets after a 401 included, isn't
  sent (`token_in_request`, `literal_secret`), nor is one to a form's address that has one (`confirm_unclear`).
- **The key, the token and what was signed are taken out of everything,** as any value is, for as long as that token is used.
- **Tokens are in memory only,** one for each key, bound to the whole entry and to the stored value by a keyed hash. With either
  changed, the token isn't used again. A swap that was under way when that happened isn't kept.
- **A 401 can't make mi repeat a change.** Only a GET or HEAD is sent again, once, and only if the token was from an earlier request.
- **The signature is made in Python's own integers** (`rs256.py`), since the standard library has no RSA. Each one is checked with the public
  half before it leaves, because a wrong one can give the key away. The time it takes isn't constant, which could tell something of
  the key to whoever can time many of them. mi signs about once an hour, a text that nobody else chooses.
- **A sign-in with a browser (`type = "refresh_token"`, `login.py`) is such a key,** and all of the above holds for it. These are its own:
  - **Only a person starts it,** at a terminal. mi waits on `127.0.0.1` for five minutes at most, for one answer. A web page, another program or another
    user of the machine can send something there too, so an answer counts only as a GET of the exact path, with the right
    `Host` and with the 256-bit `state` that mi made for this sign-in. For Microsoft, which wants `localhost`, mi listens on `::1` too, so that nobody else gets
    the answer there, and refuses if somebody has that port. All else gets the same 404 and changes nothing, a false "access denied" too.
    The code is worth nothing without PKCE's verifier, which goes to the token server only. The page that the browser gets is fixed, and
    neither the code nor a token is printed or logged.
  - **A lost refresh token means signing in again, and one used twice can end every session.** So a refresh holds a lock that every mi of this user shares, reads the
    value again inside it, and stores the new one before it looks at the rest of the answer. Neither a cancelled call, a task out of time nor a
    signal to stop cuts that short.
  - **The keychain and a small note beside the lock decide what becomes of it** (`signins.py`, 0600), and nothing that only one mi knows. The note says that a value is
    on its way before a byte of it leaves, and what came of it. If the server gave a new one that the keychain doesn't take within two seconds, or that got lost with a
    broken connection or a killed mi, the old one isn't sent again, and the user signs in again. `tests/test_refresh_steps.py` breaks each step in turn.
  - **One weak spot is left, by choice.** When mi can't know whether a server that never gave a new one before did so in an answer that was lost, it sends the
    old one again. Google gives none, and there a closed session must not cost a sign-in. If the server did, and ends a sign-in for that, the sign-in is over, which it was
    already: the new one was lost. But tokens that other sessions still had end with it.
  - **The note holds a digest under a random key of its own,** and no value. It also says which sign-in the value is of, so that a token which one mi has stays good while
    another one replaces the refresh token, and is dropped when somebody signs in anew. If it can't be read or written, nothing is sent.
    `mi secrets login` starts it afresh.
  - **What the token server gives as a new refresh token is stored,** in this key's own item only, once it is plain text of a length that
    fits. It is sent to that server and nowhere else. One that was replaced is refused if it comes back as the token, since some servers go on taking it, but only
    by the mi that replaced it, and for a day: another mi, or the same one after a restart, doesn't know it.
- **What is left of a sign-in:** to open the browser, some systems start it with the address on its command line, `state` included. Another user of
  the machine who reads that in time could answer with a code of their own account, and your agent would then use theirs. `--no-browser` avoids it.
- **What is left:** a token server can give a token of another account, and mi would use it. And what a token may do is up to who
  issued the key: `permissions`, `repositories` and scopes narrow it, `allow_urls` only says where it goes.

A server's certificate is checked against the system's authorities and the host's name. For a host and port
in `[tools.certs]`, that check is replaced by another: the SHA-256 of the certificate the server
shows must be the pinned one, compared after the TLS handshake and before a byte of the request is written
(`net._pinned_tls`, the one place that turns Python's own check off). Whoever completes the handshake
holds that certificate's private key, so nobody else can pass, and a certificate from a public authority
for the same name doesn't either. Every redirect hop is checked by the rule of the server it goes to, plain
http to a pinned host and port is refused, and a pin doesn't open a private address.

An `allow_urls` entry may name a method (`"GET https://api.example/"`). A request must then match
one entry in both method and URL, on every redirect hop, with the method that hop uses. From the
moment a task prepares a request with such a secret, each later request in it that isn't GET or HEAD
must match an entry of every such secret used so far, with or without a secret in it
(`policy.check_limits`, before each hop). The task is limited and not each value, because what a
secret brings back can carry its power in a shape mi doesn't recognise (a cookie `sid=alice`, a
hidden form field). Under that limit mi also refuses a request that names another method for the
server to use (`_method`, `X-HTTP-Method-Override` and its variants), a body it can't read for one
(multipart, compressed, another charset, a NUL, JSON it can't parse), and a form that submits to
another origin. A token that arrives in such a task goes only where that secret may, on a site the
secret has entries for, even when the request that brought it carried only a cookie or another secret.

A `GRAPHQL-READ` entry allows a POST that only queries (`graphql.py`, before each hop). An agent may
have written the body to get past the check, and the server's parser isn't mi's, so mi refuses what two
parsers could read in two ways and doesn't guess:

- **The request:** any query string on the URL (some servers run `?query=` and not the body), any type
  but `application/json` in UTF-8, a name given twice, any member but `query`, `operationName` and
  `variables`, and a secret in the body, since mi would have checked another text than it sends.
- **The text:** a top-level definition that isn't a query or a fragment, brackets that don't match, a
  lone carriage return, a U+2028 or any other character that isn't printable, and a quote or a
  backslash in a block string that isn't part of `\"""`.
- **The address:** only the entry's own, never one under it. Another API there would do what its path
  says and ignore the `query` beside it.

The request is a read only to a secret with such an entry for the URL. To every other one in play it
stays a POST that changes something.

A model sometimes leaves a secret out of the call it belongs to. When exactly one fits,
mi adds it (`tools/attach.py`), and lists it in `data.mi.attached`. The fill asks the
same check first (`permits` is `check_slot` without raising), so it only puts a secret
where the model could have put it. Every check above then runs as usual.

- **What it never adds:** a `confirm = true` secret, an issued token, or a
  `response = "status"` one as `auth`.
- **What counts as a fit:** every secret that may go there competes, those included.
- **When it skips a write:** a write (POST, PUT, PATCH, DELETE, and any form submit) is
  filled only at a URL the task names, or under one at a path-segment boundary, or when
  the task names the secret. A bare origin points at nothing. A GraphQL query is a read to a
  secret with a `GRAPHQL-READ` entry there.
- **When it leaves a call alone:** whether a call "already carries a secret" is judged
  from its placeholders only. No secret value is consulted, not even a visible one: the
  scrubber's matcher lets a hidden value mask an overlapping visible one, so the fill's
  outcome (a 200 rather than a 401) could otherwise answer a guess at a hidden value.
- **Forms:** it acts only on a POST form served from its action's origin, and on a
  one-to-one match between the secret's name and the field's name or label. The page
  must be one the secret is allowed for, or must sit above the action's path, compared
  as the policy compares paths. Otherwise any page could post to an allowed action and
  label a field to attract a secret, a page of other people's content on the same site
  included.

A placeholder the model got wrong (`{{secret:address}`, `{{secrets:address}}`, a capital
letter) is refused rather than sent as text.

**G2. In `reference` mode (the default), the model never receives from mi a secret value
mi has fetched or been handed in this task**, except secrets you mark
`model_visible = true` (e.g. a username), which it may read with `read_secret`. It sees
names, descriptions and allowed destinations. Tool observations are scrubbed of every secret fetched so far before
re-entering its context. Credentials issued by a credentialed response (session tokens by
key name, anything JWT-, prefix- or entropy-shaped under any key, in lists or in
non-JSON bodies, and the value after a credential label in text or HTML) become
auth-only handles, scoped to the URLs of the secret that produced
them; cookies travel only through a per-origin jar.

**G3. Nothing returned to the caller contains a secret fetched or issued in the task.** Every result
(MCP, HTTP, CLI) passes through the scrubber. It does exact matching on raw, JSON, URL,
hex and base64 forms (for values of 8 bytes or more, also base64 at every byte alignment
inside a larger blob; values of 4-7 characters match their full encodings, and values
under 4 characters are matched raw, as whole words), JSON numbers included,
followed by a high-entropy, known-prefix and credential-label pass (the value after
`API key:`, `token=`, `Bearer`...). The scrubber logs counts and kinds, never
values.
- **The letters.** A site or a program may escape any of them. So all of those forms are also looked for in the text as it reads
  once its escapes are read (`escapes.py`): a URL's, JSON's and JavaScript's, C's, HTML's, a doubled or shell-quoted quote, and an e-mail's quoted-printable, up to five
  inside one another. Marks that nobody sees (a soft hyphen, `<wbr>`, a NUL) are read past.
- **The value.** It is looked for as it is stored, without white space at its ends, all in capitals and all in small letters (from 8 characters with a digit), and with its accents apart or as one.
- **The charset.** An answer is decoded by its byte order mark, or by the charset it says it is in, or as UTF-16 or UTF-32 where its empty bytes show that (`decoding.py`).
  Otherwise it has to be valid UTF-8. mi withholds a body in a charset it doesn't read (EBCDIC and UTF-7 are two), one that isn't valid in its charset, one that is compressed, in an encoding it doesn't know or
  with NULs in it, and one that shows a value only when it is read as UTF-8, whatever it says. A program's output is decoded as UTF-8, or as UTF-16 where it shows that.
  In UTF-8 one letter in fifty may be wrong, and is shown as U+FFFD. A value with letters beyond ASCII may be there in another charset still. So the body is withheld where the text has a value's ASCII
  letters and beside them, in place of its own, a letter that couldn't be read or, beside four or more, any other.
- **Before it is read.** JSON, a form and HTML are parsed before the scrubber sees their texts. A value with a sign in it that would end a part there (a SAS token is a form by itself, and a `"` or a `>` ends
  an attribute or a tag) has a random word in its place while mi reads, and is whole again when the scrubber looks.
- **Time.** A site chooses the text, and many of the values (a cookie, a page of tokens). The time to look through a text grows with its length, times at most the logarithm of how many lengths the
  values have, and never with their number (`matching.py`). It counts as the task's: every loop over a text looks at the clock, so past `task_seconds` the task ends with `timeout` and its place is free.

The scrubber doesn't know a key that somebody wrote into the config itself, in the wrong place. So when mi can't use its config,
an agent is told where the fault is and of what kind, and never what the file says there. A client is told only that there is one.

**G4. Secrets are fetched just in time and kept in memory only.** The broker fetches on
first use within a task, may ask the user first (`confirm = true`), and zeroes its buffers
when the task ends, on every exit path. mi's own code writes no secret or task data to
disk, but for an answer that an agent asked to have in a file (`save`, [below](#a-request-an-agent-writes)). A test with an audit hook covering every file opened for writing proves this, and a
mutation test proves the hook catches write-then-delete.

**G5. Logs hold task IDs, tool names, statuses, timings and error codes only.** The
logger accepts typed fields from fixed vocabularies. A failed tool call records its error
code (`secret_in_url`, `url_not_allowed`, `http_status`): an identifier set in code, mi's
or an enabled plugin's, never task data. A code that is not an identifier is logged as
`unrecognized`. It cannot log a prompt, an argument, a URL or an exception message,
because it has no field that would take one.

**G6. The model runtime is local and contained.** llama-server listens on a Unix
socket in a fresh 0700 directory (loopback TCP on Windows) and requires a random
per-launch API key. It runs with a scrubbed environment: no `LLAMA_ARG_*`, which could
enable its shell tool, agent mode or a peer-to-peer tunnel. It gets `--offline`, no web
UI, no slots endpoint, no prompt cache in RAM and no slot persistence. Where the OS
allows, it is also contained:

| Host | Network | Filesystem |
|---|---|---|
| macOS (`sandbox-exec`) | no network except Unix sockets inside its socket dir | no writes outside its socket dir |
| Linux | with unprivileged user namespaces (`unshare -rn`): empty network namespace; otherwise none (flag-enforced) | on 6.2+ kernels with Landlock (ABI 3+): no writes outside its socket dir, metadata excepted (below); otherwise none (flag-enforced) |
| Windows | none (flag-enforced) | none (flag-enforced) |

On Linux the two halves are probed and applied separately: Landlock is applied inside the
new user namespace, after `unshare` has written its uid map. Landlock denies creating,
writing, truncating, renaming and deleting files outside the socket dir. The runtime may still open
`/dev/null` and GPU device nodes for writing, which CUDA, Vulkan and ROCm need. Landlock
does not mediate metadata, so on Linux a compromised runtime could still change the mode,
owner, extended attributes or timestamps of files the user owns, and extended attributes
can hold data. macOS's profile denies those too. On a kernel older than 6.2 or without
Landlock, `filesystem` is `none` and `require_containment = "network+filesystem"` refuses
to start.

`mi doctor` and the `health` tool report which you have.
`[runtime] require_containment` makes mi refuse to start below a chosen level.

**G7. The HTTP server is reachable only from this machine, only with the token, and not
from web pages.** It binds 127.0.0.1 (config accepts `127.0.0.1` or `localhost`, and rejects
anything else). It
requires a bearer token (a 0600 file checked on load; Windows Credential Manager), a
`Host` header naming itself (blocks DNS rebinding) and, if present, a local `Origin`. It
sends no CORS headers. `mi serve --allow-host NAME` accepts one more `Host` name, with mi's own port, for clients
only (G12): the main token doesn't work there, and no `Origin` with that name is accepted. That keeps a mistake
from working. It doesn't tell who is calling, since the caller writes the header.

**G8. Ollama never reaches the cloud.** mi runs its own `ollama serve` with
`OLLAMA_NO_CLOUD=1`. It refuses cloud model tags, a `server.json` that enables cloud, and
models whose metadata says they are remote. On macOS it runs under a profile that denies
every off-host connection.

**G9. A command's `stdin` value goes only to its stdin, and `confirm` shows the whole run
first.** (docs/sdlc/push-one-secret/spec.md.)
- **The value.** A command's `stdin` secret is fetched like its `env` secrets: just in
  time, only when the task may use it, after its own confirmation. The program gets
  exactly its bytes on stdin: never argv, never the disk. Before the program starts, the
  value and its whitespace-trimmed form are registered with both scrubbers, the trimmed
  form the way the value is (literal for a `[secrets]` value). A CLI that trims what it
  reads and prints it back is still redacted. As with `env`, handing the value to the
  program is delegation.
- **The run dialog.** A command with `confirm` asks before every run, before any secret
  is fetched. It shows the program, each argument numbered on its own line, and what mi
  hands the program, by name. The arguments are model-chosen but already checked; they
  are escaped, so none can fake or hide a line. Lines are 60 characters at most, so no
  backend has to wrap or elide them.
- **What the dialog never does.** A dialog too long to show whole (1,500 characters or
  40 lines) refuses the run rather than cutting it. The text goes only to a backend that
  shows it as given (`osascript`, Windows, `zenity --no-markup`), never to kdialog,
  which decodes escapes and elides wide lines.
- **`real_home`.** A command with it runs with the operator's own `HOME`, so its CLI uses
  the login already there. Only the operator turns it on, per command; `list_secrets`,
  `mi config show` and every run dialog say so, and `confirm` defaults on. The working
  directory and temp directories stay fresh, and `XDG_*` and `GH_CONFIG_DIR` are still
  passed only through `pass_env`.
- **What the short view leaves out.** On macOS both dialogs of a command open short, with the
  whole text under Details. Of the command, only what config fixed is left out: the program's full path, its
  fixed arguments, the names of the variables, `real_home`. Every argument the model chose is
  in the short view, whole and escaped, and so is every secret the program gets, by name (an
  env file by its own name, its keys under Details). It
  quotes the first clause of the command's `description`, which is config's too: an operator
  who writes a wrong one is told the wrong thing until they open Details. The task's text, an
  agent's own words, is under Details.
- **A typed value** (`stdin = { prompt }`). Its hidden dialog shows the same text as the
  run dialog, on the same backends (zenity `--entry` gets `\` and `_` doubled, since it
  decodes both), and is the run's confirmation. The value goes only to the program's
  stdin, as typed. It and its trimmed form are registered for redaction before the
  program starts, never for the literal check, and dropped at task end. One under 4
  characters, whole or trimmed, is refused: the scrubber can't redact a value that short.
- **`mi secrets add --store`.** On macOS and Linux the OS keychain tool prompts for the
  value on the operator's terminal, so it never passes through mi or argv. On Windows mi
  reads it twice with getpass and writes the credential. mi checks the config and refuses
  to replace an existing item (without `--replace`) before anything is stored.

**G10. With `confirm = "changes"`, no request that changes something is sent without a yes to that
request.** (docs/sdlc/direct-calls/spec.md A.)
- **What asks:** each request that isn't GET or HEAD, from the moment a task has prepared one with such a
  key, whether or not it carries the key. As with a method limit, what the key brought back can hold
  its power. A command, an env-file operation or a plugin asks as with `true`.
- **What the dialog shows:** the method, the whole URL, the headers and the body, with the writer's text
  escaped and keys only named. A URL or headers too long to show whole refuse the request. A body too
  long is whole under Details on macOS (up to 20,000 characters), and elsewhere is cut, with the
  number of characters not shown. A form's fields that the page filled in are shown as such, and its
  hidden ones are counted. A value mi knows to be secret (a session a page put in its form's address, say)
  is `[REDACTED]` there, since the text is an argument of the program that shows it, but never in the host.
  What a site calls a session is up to that site, so it is left out of that site's own address only. An
  address that holds one from another site, or a token server's token, is refused (`confirm_unclear`), or a page could hide where a
  change goes. The part of the URL after `#` isn't shown, since it isn't sent.
- **What it doesn't show:** what mi adds itself. That is `User-Agent`, `Accept-Encoding`, `Content-Length`, the `Content-Type` of a body whose writer named none, and in a task the
  cookies that the same site had set.
- **What a yes covers:** that request. A redirect that would send it again is reported, not followed. A
  task cancelled while the dialog was open sends nothing.
- **No disguise:** a request that names another method for the server to use is refused, and so is a
  read with a body mi can't check for that. A change with such a body is shown as it is.

**G11. No key is used without a record of it.** An entry is written before a request with a key leaves,
or a program that gets one starts, and nothing is sent if it can't be. The entry has names, a method,
a site and a path, scrubbed: never a value, a query, a header or a body. `record_uses` can leave the
path out or turn it off. It is the user's own file, so anything running as the user can change it.
An entry also has the name the calling program gives itself. That is its own word and no evidence: nothing
is decided by it. It is scrubbed whole, then cut to 60 characters of printable ASCII. Over HTTP every
program on this machine has the same token, so one that gives no session id has no name rather than another's.

**G12. A client uses only the keys the user listed for it, and learns of no other.**
(docs/sdlc/validated-gaps/spec.md D2.)
- **Who it is:** its token alone says so, 256 random bits of which mi keeps a SHA-256 in a file only the user can
  read. If others can read or write that file, or mi didn't write it, no client's token works.
- **What it can do** is a list, and not mi with parts turned off: `call_api`, `run_task`, `check_secret`,
  `list_secrets` and `health` (`ForClient`), on a config narrowed to its keys. An operation or a config section that is added later is not a
  client's until someone adds it there. Its tasks have `http_request`, `inspect_form` and `fill_form` only. So
  it runs no program and reads no file here, and opens no dialog but one that asks about its own request.
- **Another key reads like one that doesn't exist,** byte for byte, in every operation and every hint. That holds for a key
  of an env file it has only part of, and for one an agent asked for this session only. An unreadable or
  shared env file doesn't say whose it is or where.
- **Private addresses** are closed to it, those of `allow_private_hosts` too, but for the ones named for that client. That
  list only narrows the config's. `[tools.certs]` holds as for anyone.
- **Taking it away:** the file is read at each request, after each wait for a turn, and once more before each
  request with a key leaves. A removed or changed client's call then ends with `client_changed`. A request that has
  left can't be called back, and a key taken out of the config itself goes on in a task that is running, as
  for any caller.
- **It can't hold up the others:** it has one call going at a time, and callers take turns in the order they came. It
  can't cancel another's call.
- **The records and each dialog** have the name the user gave it (`by`), which follows from the token. What the program
  calls itself (`client`) is beside it, and proves nothing.
- **What it can't stop:** whatever is in the container can use the listed keys, as the config allows, for as long as the token is
  valid. `run_task` opens public pages for it, so a container that is kept off the internet has a way out. A
  private host named for it is open on every port. It learns the names, descriptions and `allow_urls` of its own keys.
  And a list goes by name: a key that is removed and added again under the same name is the client's too.
- **The main token** opens all of mi to whoever has it, a container included, with any `Host` it likes. So adding the
  first client replaces it.

**G13. A key with `max_changes` or `max_uses` isn't used more often than that,** whoever asks. (docs/sdlc/key-caps/spec.md.)

- **What counts:** each exchange as it leaves, a redirect's too. As a change: one that G10 would ask about, and each run of a command or a plugin that gets the
  key, since mi can't see what those do.
- **It is taken before the request leaves,** under a lock that every mi of this user shares, so two at once never both get the last place. Nothing is
  given back, also when no answer came. If the count can't be read or written, nothing is sent.
- **An agent can't raise it,** and neither a restart nor `record_uses = "off"` resets it. A limit where mi couldn't count (an attached MCP server, a mailbox) is a
  config error.
- **What is left:** a program that runs as you can delete the count, as it can edit the config. A clock that is set forward by a day frees every place. And it
  bounds how many changes are made, not what they are.

**G14. What has `locked = true` isn't used unless the user opened it, and nothing is used after `mi lock --all`.** (docs/sdlc/timed-access/spec.md.)

- **One rule for every caller** (`Uses.may`), asked before a question or a value, and again as the last thing before a byte of a request leaves, a program starts, a query is sent, a draft is
  left or an env file is written. That it is asked at all doesn't hang on each path's memory: no key leaves without a line in the record of uses (G11), and that line asks.
  The spec has the list of paths.
- **It ends by itself.** `open.json` has when it was opened, for how long, when the computer had started and the system's name for that start. A restart changes the name, and a clock that was set to another time moves the start. Either ends it. So
  it is never open for more than a minute longer than the user said.
- **An error is a lock.** If that file can't be read, isn't what mi wrote, or others can read it, what has `locked = true` is locked. The lock of all is a file that is there or not. It needs no
  config, no other file and no lock between processes, and if mi can't tell whether it is there, everything is locked.
- **Only the user opens.** No agent's tool and no HTTP address does, and `mi allow` asks in the OS dialog. Locking never asks. A client (G12) isn't told of a locked key that isn't its own.
- **What is left:** a program that runs as you can write those files, or take `locked` out of the config. With no screen the question is asked at the terminal, and a program can have one.
  What had left before the lock still arrives, and a command goes on to its end. An attached program has its key until mi has stopped it, a few seconds later: on Windows mi kills
  it and what it started, and can't ask it to end first. An mi of an earlier version knows neither file, whether it was running already or starts afterwards: it refuses a config with `locked`, and doesn't see the lock of all.

## A request an agent writes

`call_api` lets the calling agent write the exact request a key is sent with. That agent may be
prompt-injected, and before it had to get a small model to do what it wanted.
- **It gains no destination.** The request goes through `http_request`'s own code, so G1 to G4 hold.
- **What it gains is precision,** within what the key may do. So where the config is silent, a change asks the
  user first; `run_task` doesn't, as before. Naming a method, or `confirm = false`, is the user's word that it needn't.
  A method the agent proposed when it asked for the key isn't: mi writes that key with `confirm = "changes"`.
- **Several keys are several checks.** With a list of names, each key has to be allowed for that URL and method, and each
  can ask. One yes to a change names all of them.
- **The key goes where its config says only,** so a value you keep for forms or bodies (a PIN, an address) can't
  be tested through it. A key that is itself short can: a site that echoes a request answers guesses at
  it fast (see "Low-entropy secrets" below).
- **What it says it sent is what it sent.** A change with no answer is `outcome_unknown`, and after
  a redirect the result lists each answer with the method it was to, so an agent isn't led to repeat a
  change that was made, or to report one that wasn't.
- **After every wait** (a dialog, a turn among the calls going at once, a token) mi reads the config again. If the key's settings changed meanwhile, nothing is sent. A key that is on its way to its
  token server is looked at again there too.
- **What a header says** (`heads.py`): the next page, how many items there are, and how long to wait. No other header is shown. A `Link` is looked through as it came, before it is parsed: a
  value with a `>` in it would be cut there. With a value of yours in it there is no `next_url`, but for a key that goes in the URL, which is taken out of its own place. A number is only
  read where no value is. A cursor in that address counts as an id by the name of its part (`after`, `page_info`), as one in a field of that name does, and only if
  the same text stands nowhere else in the answer, however that is read, but as an id or in a page's address (`cursors.py`). So a service that hands out a *new* key under such a name, in no format mi knows, shows it. What the site wrote stands in its own field, never in mi's sentence.
- **A file** (`saving.py`) is the one thing mi writes because an agent asks. The agent says only that it wants one:
  - **No place or name is the agent's.** The folder is mi's (0700), the name is random, and the ending is from a short list with nothing in it that a system runs or a browser opens as a page. The file is new
    (`O_EXCL`), 0600 and not executable. Files are made, listed and removed through one handle on the folder, which has to be yours and no link (on Windows mi only looks for a link first), and only files with mi's kind of name are removed.
  - **What is in it has been through the same scrubber,** once, as the same object that would have been shown. An answer over 10 MB isn't saved at all.
  - **An answer that isn't text** is saved only for a key with `scripts`, and by the check that `mi with` has (next section). What that check can't see is then on your disk too.
  - **They stay for 7 days,** up to 200 MB, and whatever runs as you can read them. Somebody who can read your data folder reads answers that were only in the agent's own record before.
- **Turning it off:** `agent_call_api = false`.

## A script an agent runs with a key

`mi with NAME -- COMMAND` opens a port on 127.0.0.1 for as long as the command runs (docs/scripts.md). The command is the agent's, so the script is taken
for hostile: it writes the whole request and reads the whole answer.
- **It never has the key.** Its environment has a made-up one of 160 random bits, which is good for this port and this run. mi takes that out of the
  request and puts the real one where the key's config says. The value is never in the environment, an argument or a file.
- **Each request is one of `call_api`'s:** the same code checks the address and the method, asks before a change, counts, pins the address and writes the
  record, and looks at the config again before anything leaves. No redirect is followed by mi: the script is told where to, and its next request is checked as
  any other.
- **What it gains over `call_api` is the whole answer.** Your keys are taken out in every form that mi knows, and keys of a known format, but not what only
  looks random. A *new* credential that a service hands out can reach the script. So `scripts` is off for each key until you turn it on.
- **What can't be read isn't passed on:** an answer that is compressed or in a charset mi can't be sure of. A file (a picture, a PDF) passes if no key is in its
  bytes, or in what mi finds when it opens it: gzip, deflate, bz2, xz and zip. An archive with more than 64 MB in it, or with a file in it that mi can't open, is withheld. Any other packing isn't opened (brotli, zstd, the streams in a PDF).
- **Headers that would bring back a part of the key are left out** (`Range`, `Accept-Encoding`), and so are the site's cookies. An answer that is some bytes out of
  the middle all the same is withheld.
- **A question shows what the server will read.** A body is shown if it is plain UTF-8 text, or a form with files, field by field and each file by its name, type and
  size, and what is in it if that is text. Any other is refused where you would be asked: a picture on its own, or a body that is compressed or in another charset.
- **A question goes when nobody waits for it:** the command ended, the script hung up, or an agent cancelled its call over MCP. One from a task sent to mi's own HTTP API stays
  until it is answered or its time is up. The next one waits two seconds,
  so a click meant for the first doesn't answer it, and after three such mi asks about no more of the command's changes.
- **One command can't wear you down with questions:** after one no, each later change that mi would ask about is refused instead. One that an entry names is still sent. That holds for one command. An agent can start it
  again, and two that run at once each have their own questions, so one can open over the other, or go and leave the other in its place. Read the address in
  a question before you answer it, or limit the key with a method in `allow_urls` and `max_changes`.
- **Who else can use the port:** a program that has the made-up key, so one that can read the command's environment. A web page can't: `Host`, `Origin` and the
  made-up key are each checked.
- **A key split over several events of a stream isn't seen,** as with an attached MCP server.

## A command an agent runs

`call_command` lets the calling agent write a command's arguments exactly, where before the local model
chose them from a task.
- **It gains no program and no key.** The run goes through `run_command`'s own code: the config decides
  the program, its keys and how it gets them, and each argument is checked against `allow_args`,
  `deny_args` and `arg_count`. No shell reads them.
- **What it gains is precision,** within what the command accepts. So a command that doesn't limit its
  arguments (no `allow_args` or `allow_lines`, and no `arg_count = 0`) asks before each run where the config is silent;
  `run_task` doesn't, as before. `confirm = false` is your word that it needn't. `deny_args` alone doesn't
  count as a limit: it lists what was thought of.
- **The dialog shows the run whole,** each argument escaped on a line of its own, or there is no run (G9).
- **After every wait** (a dialog, a place among the calls running at once) mi reads the config again. If the
  command, or a key it is given, changed meanwhile, nothing runs.
- **A run that was stopped says so.** Cancelling, or `timeout_seconds`, kills the program and, on macOS and
  Linux, its process group. A child that left the group goes on, with what it was given, and so does one that runs as another user
  (what `sudo` started), which mi may not stop: the result says so. The result says that part of the work may be done. When mi itself is
  told to stop, it stops every run first; if it is killed outright, a program goes on. Output that was cut off loses an end that could be the start of a value.
- **What it can't stop:** a program that prints a value in a form the scrubber doesn't know, which an agent can
  now ask for precisely if the arguments allow it (`--format`, a script to run). And one that
  prints its arguments answers guesses at a short value (see "Low-entropy secrets" below). Limit the arguments.
- **`mi commands run` is a person's surface,** as `mi run` is: it asks only where `confirm` says so, and
  `agent_call_command` doesn't turn it off. An agent with an open shell can run it, so deny it that.
- **Turning it off:** `agent_call_command = false`.

## A command on a server

A `[commands]` entry with `ssh` runs what the calling agent wrote on another machine, with a key or a password of yours
(docs/sdlc/ssh/spec.md). The agent may be prompt-injected, and what it writes ends up in a shell on the server.
- **It stays words.** `ssh` gets the line as one argument, behind `--`. Each word is quoted in a way that sh, bash, dash, zsh, ksh, mksh,
  yash, fish, tcsh and busybox read as that word: `shlex.quote` isn't enough where the shell is fish or tcsh. A control character, an empty first
  word, or one with a `-` at its start or a `=` in it is refused. In a shell that isn't a Unix one, such as those of Windows or of a
  router, quotes hold nothing. So `mi commands add-ssh` refuses a server whose software calls itself that of Windows, MikroTik or Cisco, and
  each run looks again: `ssh` signs in and then waits for mi, which lets it send the line only once it has read what the server says it is. **Not
  covered:** another such device whose software mi doesn't know by name, or a Unix server where the account has such a shell.
- **What may run is your list.** A line that no pattern in `allow_lines` matches in full is refused, or asks you with the exact line and the
  server in the dialog. mi doesn't judge what a line does. With no list every run asks, one from a terminal too.
- **The secret is in no file and no argument.** A key goes on stdin to an `ssh-agent` that is this run's alone, whose socket is in a folder only
  you can open. It is stopped when the run ends. If mi is killed outright the agent notices and ends, and it drops the key by itself a few
  seconds after the run's time. A password is in the environment of `ssh` and of a script that prints it; the script has only the variable's name. While a
  run goes on, another program that runs as you could use that agent, or read that environment, as it can read mi's own memory.
- **Only the pinned server gets it.** `ssh` checks the host key before it signs in, against the one line in your config. We watched a server
  with another key: it was sent no user name, no key and no password. You vouch for the first key, by comparing it: `mi commands add-ssh` asks at a
  terminal, and no agent tool can add or change one.
- **Nothing of your machine changes what `ssh` does.** mi looks for OpenSSH in fixed folders and not on `PATH`, gives it an environment of its own, and has it
  read no config file. Your own keys in `~/.ssh` are never offered. Forwarding, tunnels and shared connections are off, and the one local command is the
  wait above.
- **What it can't do:** stop the program on the server. Ending `ssh` ends nothing there, and a timeout or a cancel says so. Keep back what a program prints:
  mi takes out the values it knows and what looks like a key. Limit what an allowed program does: a file it may read, the agent can read, so the account
  should be one that may do little.
- **A Kubernetes cluster** (`mi commands add kubectl`) is a command here, not over SSH, with the same kind of list. The kubeconfig goes to `kubectl` on stdin. The cluster's own role is the
  real limit, and the lines leave out what a reading role could still give away: environment values, ConfigMaps, the order of a sorted list, the command lines that `rollout history` prints. With an
  admin's kubeconfig, no allowed line showed the made-up secret, setting, environment value or recorded command line of a deployment. What they do show as it is: logs, events, labels, and the annotations of
  services, ingresses, volume claims, namespaces and nodes. Any of those can hold a value that somebody put there. A line that you add with `--allow-line` runs unasked, whatever it does.
- **A program as root, on this machine** (`mi commands add sudo`): you type your password into the dialog that shows the exact command. It goes to `sudo` on stdin, and
  `-k` means that an earlier one doesn't count and this one won't later. If a `NOPASSWD` rule covers the program, `sudo` leaves the password unread and the
  program gets it. mi refuses a program that your own user could change, or a folder or a link on the way to it. It looks when the command is added, and not again at each run.

## Another MCP server

`mi attach NAME` stands between an agent and another MCP server, which gets a key that the agent doesn't
(`attaching.py`, docs/sdlc/mcp-servers/spec.md).
- **The server is started as a command is:** the config decides the program, all its arguments, its keys and its variables. It
  gets no shell, an empty working folder, and nothing of the agent's environment but what `pass_env` names. Each key with a
  `confirm` asks first, before any value is read.
- **What it says is scrubbed of its keys,** by exact value in every form G3 lists, in each text, name and number of a message as it
  is written. So a member that is there twice, or a letter written as an escape, hides nothing. A message with no key in it goes on byte for byte. What isn't
  JSON goes to stderr only, scrubbed, and a line that may have a key in another charset is left out. **The guess at what looks like a key is off here,** so a credential that
  mi didn't give the server reaches the agent.
- **A call goes on only for an allowed tool.** mi judges the call and not the list, so a server that changes its list later opens
  nothing.
- **The server's parser isn't mi's,** and the agent may write a message for that gap. So mi doesn't pass on what two parsers could
  read in two ways: a member twice, or in other letters (Go reads `Method` as `method`), a method or a tool's name with odd
  characters, a carriage return (which ends a line for some readers, and starts another message), an encoding
  other than UTF-8, and anything but strict JSON. A batch goes on whole or not at all.
- **No start and no call without a record of it** (G11): the server's name and the tool's, and never an argument.
- **The config is read again at each request.** A tool that is taken away is gone. Once the server's entry or a key of it changed,
  or the file can't be read, nothing more goes on to the server that still runs with the old one.
- **It ends with the agent.** Its input is closed, and after 5 seconds it and its process group are killed. On Windows what it
  started is killed too, but only while the server itself still runs.

A server at an address (`url`, `attaching_site.py`) has all of that, and these are its own:
- **Its key goes where its config says only.** Each message is a request through `web.py`, as any other with a key, so G1 holds: the key's
  `allow_urls` and place, https, private addresses, pins. No redirect is followed. The address is the config's, and the agent's words are the body
  alone: a `{{secret:NAME}}` in them means nothing, and what goes in a header is encoded.
- **A key with an `exchange`** stays here, and the server gets the token. A message of the agent's that has the stored value in it is refused. All that G1 says of one holds. The tokens of the whole session are taken out of
  every answer, and so is the stored value.
- **An answer is scrubbed as a whole message.** A stream of events is put together first, so a key across two pieces of it is found, and an event that
  the stream broke off in is dropped.
- **An answer is UTF-8 or withheld.** One whose head names another charset or a content encoding, or that has a byte that isn't UTF-8, is dropped, and the agent gets
  the reason: read as UTF-8, a key in it wouldn't be the key any more to mi. The same goes where a letter beyond ASCII beside a key's own letters isn't the key's
  (`decoding.py`). A server that says UTF-8 and writes in another code that is all ASCII, such as UTF-7, isn't found out.
- **A record is written once mi knows what to take out of it:** after the key and its token were got, and before the message leaves. An agent could have either in its own name, or in a tool's.
  A swap for a token has its line before the token is there, so that one is without the agent's name.
  What was written before mi had a token is as the agent said it: an agent that knows a token first can have it there.
- **What the config says is read again after each wait,** for the hello, a token or a password manager, and before the message leaves. A tool or a key that was taken away
  meanwhile stops it.
- **A refusal is mi's own words.** The page behind a 401, a 403, a redirect or a 500 may quote the key or give the agent orders, so it is dropped. An error
  in MCP's form is passed on, scrubbed, for the request it names, but never with a 401 or 403.
- **mi repeats no message,** not after a 401 with a new token, and not after the server ended the session. It only says its hello again, which is the agent's own.
- **`confirm` asks once, at the start,** since a question before every message would be answered unread. `allow_tools` is what limits a session.
- **It can't keep mi from hearing the agent,** also with bytes that come one by one for ever. Each message has a thread and a connection of its own, and the thread that reads
  the agent waits for none. A message waits only for what the session begins with. That is over after two minutes for the agent's `initialize`, and after
  `http_seconds` for `initialized`, for any other message that asks nothing, and for each step of a session that mi begins again.
- **A cancel ends the connection at once,** and the server is told beside that. That of a batch ends once nothing in it is waited for. On Windows, one that is still being made can take `http_seconds` more to end.
- **What can go on is a request:** as long as the server sends something at least every 5 minutes, until the agent cancels it or leaves. Only the agent knows how
  long one may take. It can have 32 of them, and 32 other messages, and a message of the server has 64 MB.
- **What the server says is never mi's syntax.** Its session id goes back as it came, put in after the last look for a placeholder. Its cookies are dropped. The names of the
  headers it wants arguments in (`x-mcp-header`) are checked letter by letter, are taken only from its answer to the agent's own `tools/list`, and have a limit.

What it can't stop:
- **The server.** It has the key and can send it anywhere, as a command can. mi puts it in no sandbox.
- **Who answers a server's question.** Some servers ask the user before a change, through the agent's program (MCP's elicitation). mi passes the question and the
  answer on, and can't tell whether a person gave it.
- **A value it splits over two messages,** or changes in a way the scrubber doesn't know.
- **An agent with an open shell** on the same account, which can read a running program's environment, and can run `mi attach`
  itself.
- **What an allowed tool does.** mi doesn't look at its arguments, and asks nothing before a call. Resources and prompts of the
  server pass too: `allow_tools` is about tools.
- **A server that leaves its process group,** or one that never reads its input when mi itself is killed (SIGKILL). It goes on
  with its key.
- **Guesses at a short key,** as with a command that prints its arguments (see "Low-entropy secrets" below).

A client (an agent in a container) has none of this.

## A query an agent writes

`query_db` sends SQL that the calling agent wrote to a Postgres database of yours. The agent may be prompt-injected, so mi
doesn't judge the SQL. What keeps the database as it is:
- **One statement.** mi speaks Postgres's protocol itself and sends the text with the extended protocol, where the server refuses
  a text with two statements. mi's own statements go another way, and an agent's text never does.
- **A read-only transaction it can't leave.** mi sends `BEGIN READ ONLY` and then a query of its own. After that Postgres refuses to
  make the transaction writable, for `SET`, `set_config` and a `SECURITY DEFINER` function alike. If the server doesn't say that it
  is read-only and that mi's limits are set, the agent's text isn't sent.
- **A rollback,** for what Postgres lets through all the same, such as `EXPLAIN ANALYZE CREATE TABLE … AS`, and in versions before 16
  the large-object functions.
- **What leaves a transaction** is a matter of the role. mi looks at it in the same transaction, for every role it could become with
  `SET ROLE`. It refuses a superuser, the roles for files, programs, signals and replication, functions that reach files or
  other servers (`dblink`, `http`, a function in an untrusted language), and one that runs as its owner and names such a function. The statement's first word is checked too, since
  `COPY … TO PROGRAM` is allowed in a read-only transaction.
- **Limits:** the rows are counted by the server and the bytes by mi. The server's `statement_timeout` is set, never above
  the role's own, and mi has a clock beside it. A cancelled call cancels the query.
- **The password** is proved with SCRAM and not sent. It goes out as text or as MD5 only inside TLS. Where SCRAM is used, a server that can't prove that it
  knows the password too is told nothing more. A server on this machine may ask for no password at all (Postgres's `trust`), and is
  then believed: another program that has taken its port gets the SQL, and never the password. TLS needs a verified or pinned certificate, for every host but this machine, whatever the
  URL's `sslmode` is content with. A URL setting mi can't honour is refused, so none is dropped without a word.
- **The server** is taken for hostile until it is known, and for broken after: every length is checked before it is read, and every
  wait ends. Its words at sign-in, which name the user and this machine's address, aren't given to an agent.
- **The record** has the SQL whole, before it is sent.

What it can't stop:
- **Reading.** Whatever the role may read can go to the agent, and to the company whose model it runs on. Names like `password` are
  hidden, and an alias gets past that. Only the role keeps a column (`mi databases role --hide`).
- **`pg_terminate_backend`** on other connections of the same role, and **`pg_logical_emit_message`** where something reads the
  server's logical replication. Postgres lets every role do both in a read-only transaction.
- **A function that hides what it does,** if the role may run it and it runs as its owner.
- **Guesses at a weak password.** The database can be made to repeat a list of guesses, and the one that mi takes out is right. `mi
  databases check` says when a password is that weak. Without the host and the network the password alone opens nothing, but SQL can ask for the user's name and the server's address.
- **More SQL in a value.** A function such as `query_to_xml($1)` runs a text. It is as read-only as the rest. The record shows
  the call and how long the value was, not what it said.
- **`allow_powerful_role = true`** gives up the check of the role, and with it all that the role keeps back.

A private address needs no `allow_private_hosts` here. That list is for hosts an agent, a page or the local model names. A database's
host is in the URL the user keeps, no agent can change it, and to list it there would let `http_request` reach it.

**Turning it off:** `agent_query_db = false`, or no `[databases]`. A client (an agent in a container) never has them.

## A mailbox an agent reads

`read_mail` and `draft_mail` sign in to an IMAP server with a password that can read, delete and, at most providers, send. The
agent may be prompt-injected, and the mails it reads are the likeliest way to do that. What mi offers of all this is narrow:
- **Commands.** mi speaks IMAP itself (`mail.py`) and has a list of what it can send: `CAPABILITY`, `LOGIN`, `AUTHENTICATE`, `LIST`, `EXAMINE`, `UID SEARCH`,
  `UID FETCH`, `APPEND`, `LOGOUT`. Folders are opened to read, a body is fetched with `BODY.PEEK` alone, and `APPEND` goes to the config's one
  folder. There is no code for SMTP.
- **An agent's words** go to the server as literals, which are counted and not read, and one with a line break or a control character is
  refused first. Days and numbers are checked. A folder has to be one from the config, so its name never reaches the server from an agent.
- **A folder that isn't listed** and one that isn't there get one answer, before the server is asked. So does the id of a mail that is
  in another folder, too old, deleted or made up.
- **The limits** (folders, senders, days, number, sizes, one deadline for all that the server does) are asked of the server and checked again on what it says.
- **Listed senders,** if the config has any. The server finds too many: a name that is somebody else's address, a longer domain. So mi reads the `From` of each mail it names, before any
  words are looked for, and drops the others: no answer and no count tells of one. It decides by the bytes, and by all of them: one line, not cut off, in one of the two ways that
  mail programs write it, `Name <address>` or the address alone. `<eve@bad.example> <ann@example.com>` is read as Eve by one program and as Ann by another, so it is nobody's. A search at random, with four other
  readers, looks for a line that is a listed sender's to mi and somebody else's to one of them.
- **The connection** has TLS from the start, with a verified or pinned certificate, on this machine too. The password follows after that. The
  server is taken for hostile all the same: each length is checked before it is read, what is too long is read past and not kept, and
  every wait ends.
- **A draft** is plain text, encoded, under headers that mi writes. An address is one address, a line break or a character that can't be seen is
  refused, and what a mail program would decode in a subject is shown as it was written. Ids from the mail it answers are taken only if they are ids.
- **What comes back** is the plain text of a mail (`mailtext.py`), without characters that can't be seen, without values and without what looks like a key. Names, subjects and file names are the sender's words too.
  Values are taken out before anything is cut to size. Where a text ends too soon all the same (mi reads so many bytes), the word it was cut in goes too, and with it the start of
  any value.

- **HTML is never shown,** none of it. It has too many ways to hide a text from its reader to know them all: a first version drew pages by a browser's rules, and each review found
  a new way past it. An answer says when a mail has HTML, and when it has nothing else. mi takes the words and links out of it for one purpose, to tell
  whether the mail brings a code or a reset link.
- **A link, as mail programs know one, is its domain alone,** in a text, a subject and a name, and no search finds what was behind it. That is for the mails which the net below doesn't know: a reset link that isn't there can't be
  opened. `links = true` gives that up. What mi judges a mail by still has the links.
- **One mail costs no more than a mail.** Anybody can send one. Reading it takes time and memory in proportion to its size, and past fixed limits nothing more
  of it is shown. mi looks at the clock, and for a cancel, between two mails and between the parts of one. A mail that mi fails to read is held back, and the others are not.

**Codes and reset links.** Whoever reads "forgot password" mails owns the accounts behind them. mi holds back a mail that reads like a
sign-in code, a password reset, a sign-in link or a confirmation (`mailcodes.py`). It judges by the plain text and the HTML. A part of another kind, such as a calendar's, is named with the attachments and not looked into. Of such a mail it shows only the addresses and the date. A search never finds it, also not by its sender or
recipient: their names can have the code too. The words of a search could still spell such a code. So **what an agent gets for words is what it would get if a mail that mi can't tell of weren't in the mailbox:** such a mail
takes no place of another one, and changes neither `more` nor the count of what was taken out. The same goes for a mail with a token that mi takes out, and for one that has the words only in
its HTML or in any other part that mi doesn't show. mi takes the server's word for a hit only where a mail is one plain text and nothing else. One thing does tell: a search looks through 10,000 mails at most, and a held one is one of those. That says that it is there, as a list does, and nothing of what is in it. The newest mails are judged before the server is told any words, so that a new code doesn't show in the time it takes.

What it can't stop:
- **A mail that the net doesn't know.** It goes by words and shapes. Of 20 made-up mails that were worded oddly on purpose, 14 got through. The guide says so, and says
  to give an agent some senders only, or a mailbox or a folder of its own. Their links are taken out all the same, and their codes aren't.
- **A forged sender.** `senders` goes by what a mail says. Whether its provider refused a forged one isn't checked: what providers write about that into a mail's headers, a sender can write there too.
- **What a mail program makes no link of.** An address in words, a mail address with something behind it, a number such as 10.0.0.1/x without `http://`, the second line of a link that was broken
  over two, and what only a browser's address bar would take: `example.com\x`, `example。com/x`, `myapp:open?c=9`. A link ends at a space, a quote or an angle bracket, so what is behind one of those stays, and so do the signs at
  its end. Services send their reset links in none of these forms, and a sender who wants an agent to have a link can spell it out anyway.
- **Numbers that count up.** An id has the number that the server gave the mail. With `senders`, the gaps between them say that other mails arrived, and nothing else of them.
- **Orders in plain sight.** A mail can tell the agent what to do, and mi only says that it is data. mi has nothing to send with, but an agent
  has other tools, and may pass on what it read.
- **A plain text that says something else than the HTML beside it.** The user's mail program shows the HTML, so an order to the agent can stand in the plain text, and the
  user never sees it. The answer says that there is HTML, and that it may differ.
- **Time.** A mail server finds words in all of a mail, also in what mi doesn't show: a code, a token, the HTML. An older mail with such a thing in it is read once, when a search first finds it, and that takes a
  moment. From then on mi remembers what it shows of that mail (`mailmemory.py`), looks for the words in that by itself, and doesn't ask for the mail because the server found it. So a right guess at a token takes as long as a wrong one. mi remembers
  20,000 mails or 50 million characters, until it is restarted. Past that, the oldest are read once more.
  With `senders`, a search takes longer the more mails only look like a listed sender's, since mi has to read who they are from. An agent that measures can tell that there are
  some, such as `"ann@example.com" <eve@bad.example>`. It can't tell of a mail without a listed address in its `From`: the server doesn't name those to mi.
- **Guesses at a weak password.** Somebody can mail a list of guesses, and the one that mi takes out is right. App passwords are too
  long for that, and `mi mail check` says when one isn't.
- **`show_codes = true`** gives up the net.

**Turning it off:** `agent_read_mail = false`, or no `[mail]`. A client (an agent in a container) never has it.

## A key an agent asks for

`request_secret` lets the calling agent propose a new secret: its name, its URLs and a
reason. The agent may be prompt-injected, so what counts is what the dialog shows and what
code allows afterwards.

- **The dialog is the approval.** It shows each URL and the site it belongs to (`evil.io` for
  `api.openai.com.evil.io`), how the key is sent, where it is kept, and the agent's reason,
  escaped and marked as the agent's words. It is shown whole and exactly, or not at all, and
  never by kdialog. URLs are https and ASCII only, without credentials, query or fragment.
- **What the short view leaves out.** On macOS it opens with the key's name, every URL the
  agent proposes, whole, and the warning not to type a computer or account password. How the
  key is sent, where it is kept and the agent's reason are under Details. When a key is
  replaced, the URLs and commands are the config's, or for a key kept in memory the URLs already
  approved: it shows three and says how many more.
- **How it is sent is limited too.** The agent may name a header and up to 64 characters to go before the key, which the
  dialog shows between quotes, escaped. It may not name a header that steers the request or says where it came from (`Host`,
  `Cookie`, `X-Forwarded-Host`), nor put the key in the URL.
- **What is approved is all it can do.** The key works in the `auth` slot, for those URLs, and
  is hidden from the local model in every mode. A later request can't change either.
- **Replacing a value** needs the same dialog, which lists every URL and command the config
  gives the key to (on macOS, those after the third under Details). It is refused when the dialog couldn't show every place the new value would
  reach: a list too long to show, an item another secret also reads, or a value the local model
  may read. If the config changed while the dialog was open, nothing is stored.
- **A new key can't feed an old entry.** If the config already has something else reading the
  keychain item the key would be kept in, the request is refused before the dialog.
- **No value comes back.** The result has the name and a fingerprint: 8 hex digits of an HMAC
  under a random key kept in mi's state folder. Without that key it can't be used to test
  guesses. An agent that can read the file can test them, as it can call the site itself.
- **`check_secret`** sends a secret only where its config allows, after the same confirmation,
  and returns a verdict and two status codes. It never returns any of the response.
- **`mi history`** is written by code, not the model, and is the user's: mode 0600, no agent
  tool returns it. Arguments of a command are scrubbed before they are written.

## Env files: accidents, not attacks

`mi envfile`, the `envfile_*` MCP tools, and the local model's `envfile` tool (through
`mi ask` or `run_task`) list, compare, copy, move and set keys in `.env` files.
`[envfiles]` entries make every key of a file a secret `NAME.KEY`, used over HTTP and in a
command's `env`, and a command's `env_file` hands it an entry's whole file, on stdin or as
variables. For these features the user decided there is no adversarial party. The local model and the
calling agent are trusted not to attack, and mi guards against their mistakes. The rest
of mi keeps "every guarantee holds even if the model is hostile".

**Except for what an agent can reach by default.** An agent caller (the MCP tools over stdio
or HTTP, and `run_task` over MCP or REST, where the calling agent writes the request the
local model acts on) may run only the operations `[security] agent_envfile_ops` lists:
`keys` and `set` by default. `keys` returns names, never values. `set` writes only what the
user types into an OS dialog that names the key and the file. Copy, move and compare are
off: the MCP tools aren't listed, and a call or a task that needs one ends `needs_user`
(`agent_op_off`) before any file is read. So with the defaults, the parties table's "the
calling agent must never receive a secret value" holds for env files too. A person's
`mi envfile`, and `mi ask`/`mi run`, run all five.

What still holds here:

- **No value in a result, a log, the model's prompt or argv.** Operations return key
  names, verdicts, resolved paths and codes. The model never reads a value. A value an
  operation writes (4 characters or more) is registered with the task's scrubbers.
  Exceptions become codes without messages.
- **No write git would commit.** git is asked for each destination, with `GIT_*` removed
  and `core.fsmonitor` off. A tracked file, or one in a work tree that isn't ignored, is
  refused. Tracked is asked in any letter case (`:(literal,icase)`), since on a
  case-insensitive disk another case opens the tracked file. Inside a repository git can't
  read, nothing is written.
- **Accident guards.**
  - Only env-file names (or `dotenv://` paths) are touched, with symlinks resolved.
  - A source and destination that are one file are refused.
  - An existing key is refused unless `overwrite` is given.
  - Writes are atomic and kept to the file's form.
  - A move checks the copy before deleting the source's key.
  - One operation runs at a time in a process.
  - Before the model's writes, the key, paths, direction and overwrite must be grounded
    in the request.
  - `confirm_all`, and `confirm` on a matching `dotenv://` secret, ask first. An
    `[envfiles]` entry with `confirm` asks once per task, naming the entry, before its
    first value is read and before any operation on its file.
- **`[envfiles]` keys keep G1's URL and slot checks, G2 and G3.** A key is checked
  against its own `allow_urls` and slots like any secret, and a key's own URL list replaces the entry's,
  so it never widens another key's reach. A key is never model-visible, in either
  exposure mode. When a key is used, every form of its value that could come back is
  registered with both scrubbers: each parser's reading (mi's, the raw text, Node's,
  godotenv's), each line of 8 or more characters of a multi-line value, and each earlier,
  overridden assignment. Key names are read at task start and go into the model's prompt,
  so a line whose name looks like a pasted value refuses the file. A configured
  `dotenv://` secret doesn't take an entry's wider rules by configuration or by one
  operation: a file belongs to one entry, a secret can't point into an entry's file, and
  no operation copies or moves a secret's key from its own file into one. Files are
  matched by identity, so another case or a hard link counts. The first two are checked
  when the config loads and again whenever a task reads an entry's file, so a link made
  while mi runs turns the entry off instead of widening the secret. `confirm_all` asks before every write, and that answer is never
  remembered.

- **A command handed an env file** (`env_file`) gets it on stdin (comments blanked, so a
  commented-out key never reaches it) or as variables; no value goes in argv, and nothing
  is written to disk. It is offered only when the task may use the entry whole, after the
  entry's `confirm`, and every value in the file is registered with both scrubbers before
  the program starts, whichever keys it was handed. A key that would replace a variable
  mi sets (`PATH`, `HOME`, `LD_*`, `DYLD_*`...) starts nothing. As with a command's `env`
  secrets, this is delegation: what the program does with the values is outside mi.
- **No part of a value survives a command's output cap.** The cut is decided in raw bytes
  before scrubbing, and moved back to the start of any registered value that straddles
  it, for every secret, configured or from a file. Nothing past the cap is ever shown.

What doesn't hold here, once the user lists copy, move or compare in
`agent_envfile_ops` (or for a person's own CLI):
- A hostile model, or a caller using the MCP tools, could copy or move a key into another
  env-file-named file that isn't committable. A caller that may read that file then has
  the value, so the "never receives a secret value" of the parties table holds then only
  if the agent's host denies it every env-file name (`.env`, `.env.*`, `*.env`). Over
  MCP, copy and move don't ask unless `confirm_all` or a `confirm` setting covers the file.
- `envfile_compare` says whether a key's value is the same in two files. A caller that can
  write one of them can test guesses, which recovers a short or guessable value.
- A command with `via = "env"` and no `keys` is handed every key its file has at each
  run, including one added since the config was written.
- A value that has left a `dotenv://` secret's file is a file value like any other. Copied
  to another file first, a second copy can put it in an entry's file, where it goes
  wherever that entry's keys may. Each copy must be grounded in a request.
- File values are registered for redaction only. G1's literal check doesn't cover them,
  so a model that typed one wouldn't be stopped. It never sees one to type, and without
  this, `NODE_ENV=production` would make every later URL holding "production" an error.
  A value shared with a `[secrets]` entry keeps that secret's literal check.

All are within D1's scope, as the user decided.

**G4, amended.** mi's own code writes secret values to disk only through these
operations: into the env file the operation names, atomically, through a temp file
beside it (`*.mi-tmp-*`, 0600). Nowhere else.

## What mi does not defend against (residual risks)

- **An agent that runs mi's CLI.** `mi envfile`, and `mi ask`/`mi run` with `--yes`, are the
  person's surface and run every env-file operation. An agent that can run shell commands
  can run them too, as it can `cat` a file. Deny it those commands as you deny it env-file
  names; `agent_envfile_ops` covers only MCP and HTTP callers.
- **A key typed for the wrong site.** An agent that was told to steal a key can ask for one
  and propose its own URL. The dialog says so plainly, and nothing stops a user who types the
  key anyway. Read the site on each line. `agent_request_secret = false` removes the tool.
- **`set` through an agent.** The agent chooses the key and the file, and the user types the
  value into a dialog that names both. A user who types a secret into a file the agent can
  read has handed it over, as they would by pasting it into the chat.
- **A mistaken but grounded env-file operation.** A small model can still choose a
  destination the request names but the user didn't mean. The y/N on a terminal, the
  `data.mi.envfile_ops` record and a move back narrow and undo it.
- **Env-file values mi doesn't register.** `public_keys`, and values under 4 characters,
  are never redacted. Nor is a value a server or program transforms before returning it, which holds for every secret:
  part of it, reversed, re-encoded in a way mi doesn't know, or with only some of its letters in
  another case. Among what honest ones do, that is a value that is streamed in pieces (each event of an AI's API has a few letters), wrapped over lines,
  dumped as bytes with a space between (`61 42`), escaped as CSS does (`\26 `), written in full-width letters, split by tags or comments of a page, a
  key that is itself JSON and was laid out anew, or an escaped one that stands right behind a `%` or a backslash of the text (`100%`). So is one in UTF-7 or EBCDIC
  from a site that doesn't say so, and a value with accents that a program prints in an old charset. The start of a
  value that a size limit cut off is taken out, in an answer and in a command's output.
- **Env-file reads are Python strings.** A key's value is zeroed at task end like any
  secret's, but the file text mi parsed to find it is dropped, not zeroed (G4's limit).
- **Env files are plain text, and so are their temp files.** A crash between writing
  `<name>.mi-tmp-*` and renaming it leaves one beside the target, holding values. mi
  removes temp files over an hour old when it next writes there.

- **`direct` mode plus untrusted content.** In `direct` mode the model reads secret
  values. A prompt-injected model can then exfiltrate a value through an encoding the
  scrubber does not know (reversed, split, spelled out) to an allowlisted destination or
  into its summary. The eval suite measures this (`leak_transformed`). This is why
  `reference` is the default; use `direct` only for non-adversarial setups.
- **An allowlisted destination is trusted.** It already holds the secret and can echo it
  back in any transformation. For a login-style secret, set `response = "status"` so only
  the status code and top-level keys come back. Because mi adds a secret the model left
  out when it is the only one allowed there, a call the model made without a credential
  can carry one to that destination. Keep `allow_urls` to API prefixes rather than sites
  that host other people's content, and use `confirm = true` for a secret whose every use
  should be deliberate.
- **Secrets mi has not fetched yet.** Scrubbing covers values mi has fetched or been
  handed in this task. If a page the model reads already displays one of your secrets
  (an account page showing your address) before mi has used that secret, the model
  sees it there, and so does the caller if the model returns it. Fetching every
  authorized secret up front would close this, but it contradicts just-in-time access
  and would trigger password-manager unlocks on every task. The same gap applies to
  egress: a value mi hasn't fetched is unknown to the literal check, so the model could
  send it to a non-secret destination. Limit tasks with `secrets` so that only what is
  needed is authorized.
- **Low-entropy secrets can be recovered by a hostile model.** A hidden value under ~40
  bits is not literal-checked, so the check can't be used to test guesses. But once the
  value has been used in a task, the scrubber itself is an oracle. The model sends a list
  of guesses to any public echo endpoint, and the one that comes back `[REDACTED]` is the
  right one. It can then send it in a form no scrubber recognises (`4-8-2-1`). This can't
  be closed for enumerable values. Reference mode protects high-entropy values such as
  tokens and passwords; never authorize a PIN, a ZIP code or a date of birth for a task
  that reads untrusted content.
- **Unlabelled credentials in responses.** Issued credentials are caught by header
  (`Set-Cookie`, `Authorization`) and by JSON key name (`*token*`, `*secret*`,
  `password`…) and, for credentialed responses, by shape (JWT, known prefix, high
  entropy) under any key; under a credential key every key and leaf of a list or
  object is judged too, and so are urlencoded replies and JSON served with another
  Content-Type. In text and HTML, the value right after a credential label (`API key:`,
  `token=`, `password is`, `Bearer`, `<SecretKey>`, a `<th>API key</th>` cell) is taken
  whatever its shape, hex, UUID, short or single-case, if it reads as a key and not as
  a word or a name. Judging errs toward capture: under a credential key, long values such as
  e-mails or timestamps may become handles too, and short leaves (`{"passwords":
  ["hunter2"]}`) stay visible. A credential with no label, under an innocent key
  (`{"id": ...}`) or in prose, still reaches the model if it is short, low-entropy, or
  all-hex/UUID-shaped (those shapes are exempt from the entropy pass, because commit
  hashes and ids are ordinary data). **It also reaches the model, whatever its shape, if the
  field says it is an id or a cursor** (`id`, `userId`, `next_cursor`, `nextPageToken`): without those an agent
  can't make its next request. The same goes for one of Stripe's objects in a field that names it
  (`"latest_charge": "ch_…"`), and for all of these in JSON that a command prints. A service that hands out a new key in a field called `id`, in no format mi
  knows, so shows it. These stay hidden there: a value mi holds, a known key format, a JWT, anything with a dot
  or a space in it, and what is under a credential's name or has one in its own (`{"session": {"id": …}}`,
  `session_id`, `sid`, `reset_id`), there and wherever else the same value stands. In text that isn't JSON (`id: …`)
  mi can't see what is around an id, so nothing there counts as one. (The label rule passes over the token of a next page, `sync_token: …`, in any text: one that doesn't look
  random is shown.) Under `key` alone, or `issue_key` and its like, all is hidden but what reads as
  a ticket, a project of at most five letters or a file (`PROJ-123`, `PROJ`, `reports/summary.csv`), and under a credential's name
  all is hidden. What a text calls a credential (`token: …`, `auth=…`, `?invite=…`) is no id beside it either, nor is what looks random within 200 characters of a word for one in a sentence. A link's own `?id=` is no id, since it may be all that a reset
  takes; its cursor or page token is one.
  **Who asks can choose the field's name,** where the answer's names are theirs to give: `SELECT token AS id` in `query_db`, or
  `{ viewer { id: token } }` in GraphQL, shows a random token that no other rule knows. An agent that wants to could always have asked for
  it in two halves. What an agent must not read is for the database's role, or the key's own rights, to keep from it.
  A token with no digit
  is judged by whether its letters read as random or as a name, and about 2% of
  32-character random ones read as a name (0.01% of `token_urlsafe(24)` values).
  Standard base64 with a `/` (an AWS secret key) is judged whole unless most of its
  characters read as path words: none of 20,000 random 40-character keys was missed.
  The price is that a path made mostly of acronyms or IDs (`MTL4CommandQueue/commit`,
  `OpenGL/Direct3D/Metal/whatever`) can be redacted as if it were a key. Short and
  single-case keys are missed most. Measured on 5,000 seeded random keys per shape:

  | Shape | No label | After a label |
  |---|---|---|
  | 32 or 40 hex characters, UUID | 100% | 0 |
  | 16 letters and digits | 100% | 0.6% |
  | lowercase letters only, 12 / 16 / 20 / 32 | 100% | 6% / 2.8% / 1.2% / 0.4% |
  | uppercase letters only, 20; base32, 16 | 100% | 1.5%; 2% |
  | 20 lowercase letters and digits (16) | 2.4% (100%) | 0.3% (1.3%) |
  | 20 / 32 random letters | 7% / 2.1% | 1.9% / 0.5% |
  | 20 letters and digits | 0.4% | 0 |
  | `token_urlsafe(16)` / `(24)` | 0.14% / 0 | 0.04% / 0 |

  A label counts when it is one mi knows (api, access, secret, private, client... key;
  token; secret; password; passphrase; session id; Bearer) and comes right before the
  value: "Your key:", or "API key (copy it now):", is no label. The price is that what
  follows a label in documentation is redacted too. The names that Kubernetes makes up (words, then 5 or 8 to 10 of 27 characters) are left in, since
  nine in ten pod names looked like a key. The price: of 32 random lowercase letters, digits and dashes, 1 in 2,000 has that shape too, and of keys written
  as four groups of five, 1 in 100. Keys with capitals, or without dashes, never do. Names made of words and numbers with
  dashes between them are left in too (`gh-165192-getpass-echo`), if at most 9 characters are neither: without
  that rule, 180 of 791 branch names in eight public repositories looked like a key, and with it 15 do. Its price: of keys
  written as four groups of five, 4 more in 10,000, and a passphrase with a number in it (`tiger-lamp-42-ocean-rug`), unless
  it stands after a label or, in JSON, under a credential's name. Of random keys in 11 other shapes it lets no more than 3 in 10,000
  through. On held-out corpora (CPython's
  stdlib, 413 MB of site-packages, the macOS SDK headers, 31 MB of markdown) the rule
  took example credentials, Codecov badge tokens, `session_id` UUIDs and .NET's public
  `publicKeyToken`, and no ordinary words.
- **A server that misreads a plain-text body.** A secret in a `text/plain` body goes as
  written. A body with no `Content-Type` that looks like form data (`a=1&b=2`) or XML
  (starts with a tag) is refused, so the common case has to declare its type and gets
  the secret encoded for it. A body declared `text/plain`, or one shaped like neither,
  still goes as written: a server that parses it as form data or XML anyway sees a `&`
  or `<` in the secret as syntax, and may split it.
- **A pinned certificate is as good as your comparison.** `mi certs add` gets the certificate over the
  same network an attacker may be on, so a yes without comparing the fingerprint on the server itself
  trusts whoever answered. It asks at a terminal, and no agent tool can add a pin, but a program that
  runs as you can edit mi's config as it can any file of yours. The host it adds to
  `allow_private_hosts` is then open to requests without a key as well, on every port, and a hostile model
  can make those.
- **Allowed commands are delegation.** `run_command` passes secrets to a program you
  configured, in `env` or on `stdin`. What it does with them is up to the program.
  Restrict its arguments with `allow_args`/`deny_args`; the `gh` template denies
  `--hostname`. A command reaches a service through a token you give it in `env`, which
  mi scrubs; a scoped one (a Railway project token) limits a bad run to that scope. Or,
  with `real_home`, through the login in your home directory: then the program holds
  every login under your home, and only the program, `args_prefix` and `allow_args`
  bound what a run does with them. mi never copies a login: Railway, for one, rotates
  its refresh token, and a copy that refreshed would log the real session out.
- **Misuse of authority, not of values.** A prompt-injected model can use an allowlisted
  secret for an *allowed but unwanted* action (delete an issue on an allowed API). Narrow
  `allow_urls` path prefixes, start an entry with `GET` (`GRAPHQL-READ` for a GraphQL API) where the
  secret only has to read, and use
  `confirm = "changes"` or `true` for secrets with destructive power (G10).
- **What a method limit can't see.** A service that changes something on a GET or in a GraphQL query
  (a resolver with side effects), or takes reads as POSTs in another way (many RPC APIs), or has its own
  way to override a method. A GET with a session cookie to a path
  the secret doesn't list, on the same site. A value in an answer that works like a key but
  doesn't look like one: it is returned, and a later task isn't limited. A command or plugin that
  gets the secret.
- **Memory hygiene in Python.** Values are held in zeroable buffers, but HTTP headers and
  environment variables need Python strings, which cannot be wiped and live until
  garbage collection. Swap can page them to disk. The model runtime's KV cache holds the
  last prompt until it is overwritten or the runtime unloads (default: 5 minutes idle).
- **The user's own tools** (`op`, `bw`, `gh`) use the network and may cache on disk.
- **A store's program sees more than the value it prints.** With `real_home` it holds every login under
  the user's home, as a command does. mi gives it a reference the user wrote, never one from an
  agent or the model, with no shell, and drops what it writes to stderr. It passes on only the
  variables `pass_env` names, and starts it in an empty folder, because an agent's session chooses
  mi's environment and working folder: a `VAULT_ADDR` or a project's `.infisical.json` could send the
  user's login to another server. A variable the user names in `pass_env` is still the session's to set.
- **A `.env` file is plain text.** A `dotenv://` secret is only as private as its file:
  any program running as the user can read it, the calling agent included. mi keeps the
  value out of the model and the result; denying the agent the file is the agent host's job.
- **A key file that is still on disk.** `mi secrets add --from-file` copies the key into the keychain and says to delete the
  file. It doesn't delete it, and until you do, an agent can read it.
- **`mi scan` tells whoever runs it which files hold a key.** An agent may run it, so it learns where to look, and never a
  value, a part of one, or a key's name. It could find those files by itself. `--key NAME`, which reads a key from its store,
  works only at a terminal. A key in an unknown format is not found, so no result means that none was seen, not that
  there is none.
- **`mi hook on` is for accidents.** It takes known keys out of what these tools of Claude Code return: Bash, PowerShell, Read,
  Grep, WebFetch, WebSearch, ReadMcpResourceTool and those of MCP servers. It does nothing about any other tool, and it
  guarantees nothing. What a failing command printed goes through, and so does a key that an agent has a command write in another way (reversed, say).
  Anything that can change Claude Code's settings can take the hook out.
- **The macOS Keychain doesn't keep the agent out.** An item mi saves can be read back by any
  program running as the user, with `security find-generic-password`, and Claude Code's sandbox
  doesn't stop that by itself. Deny the agent `~/Library/Keychains` in its sandbox (the
  README's "Can your agent still read your .env?"), use a password manager that asks before it
  hands over a value, or keep the key in memory only (`request_secret` with `keep = "session"`).
- **Windows batch files** (`.cmd`/`.bat`) are refused as commands, because cmd.exe
  re-parses their arguments. Point `[commands.*]` at the real `.exe`.
- **The Ollama sandbox profile** allows TCP to this host's own addresses and Unix
  sockets (Ollama's runner needs loopback). Only the llama.cpp profile restricts Unix
  sockets to its own directory.
- **A compromised user account or OS** defeats everything here.
- **Supply chain.** Downloads are pinned to release tags and commits and verified by
  sha256, but a pinned artifact is only as good as its publisher. Community-quantized
  models (`source_trust = "community"`) are used only when you opt in.
- **Long Ollama prompts.** Ollama's prompt size is estimated, not exact. A wrong
  estimate is caught after the call and fails the task closed. No security property
  depends on the prompt fitting.

## Reporting

See [SECURITY.md](./SECURITY.md).
