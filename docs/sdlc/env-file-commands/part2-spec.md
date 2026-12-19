# Spec, part 2: `[envfiles]`, keys as secrets

**Design:** [spec.md](./spec.md), approved by the user on 2026-12-16 and split into
three parts. · **Part 1:** [part1-spec.md](./part1-spec.md), merged (#20). ·
**Plan:** [part2-plan.md](./part2-plan.md) · **Status:** merged (#21; follow-ups #23).

Part 2 adds `[envfiles.NAME]` config entries, one per `.env` file. Every key in the file
is a secret named `NAME.KEY`, read fresh each task, usable over HTTP (`auth` and
`{{secret:...}}`) and in a command's `env` map.

Not in part 2 (part 3):
- `[commands.*].env_file`, `model_args`, the stdin handover, `{env_file}`;
- the digest forms and markers (B4), the SHA-256 registration in B3, `compare` (C9);
- C8's cut in raw coordinates, and the F3 probe.

IDs in brackets point at the full design in [spec.md](./spec.md).

## The user's answers that apply

- **D1.** No adversarial party for these features. What holds: no value in a result, a
  log, the model's prompt (either exposure mode) or argv (K1, K2), and `allow_urls` for
  HTTP use of a key (K3).
- **D2.** One `[envfiles.NAME]` entry per file. Every key is a secret named `NAME.KEY`,
  read fresh each task.
- **F2 (a).** Every value of 4 or more characters is secret, except `public_keys`.
- **D9b.** `confirm` is keyed by entry, for HTTP use and for operations.

## Requirements

### Config [A1, C1]

1. **Q1. The table.** `[envfiles.NAME]` takes:
   - `path`, required: absolute, or starting with `~`;
   - `description`;
   - `allow_urls`, `inject` (default `["auth"]`), `auth` (default `"bearer"`),
     `basic_user` and `response`: as on a secret, as defaults for every key;
   - `confirm`;
   - `public_keys`: key names whose values are never registered;
   - `keys`: per-key settings. A key maps to a list of URLs, which *replaces* the entry's
     `allow_urls` for that key, or to a table with any of `allow_urls`, `inject`, `auth`,
     `basic_user` and `response`.

   Rules, each refused with the entry and field named:
   - `NAME` follows the secret naming rule, isn't reserved (`cookie`, `overflow`,
     `issued_*`), and isn't a `[secrets]` name;
   - unknown keys, in the entry or in a key's table;
   - a key name (under `keys` or in `public_keys`) that isn't `[A-Za-z_][A-Za-z0-9_]*`, or
     is over 64 characters;
   - every URL, slot, `auth` and `response` as on a secret;
   - there's no `model_visible`: a key is never model-visible (Q8).

   A key named under `keys` or `public_keys` needn't be in the file, since the file is
   read at task time.

   Two entries whose files are one file (symlinks resolved) are refused, as is a
   `dotenv://` secret whose file is an entry's file:
   the key would be offered twice, and the entry's URLs and `confirm` would bypass the
   secret's own. Its settings belong under the entry's `keys`. Both are checked again
   whenever a task reads an entry's file, since a link made while mi runs can create the
   overlap: the entry is then unreadable (`env_file_overlap`, Q6). *(Review round 1, #4.)*
2. **Q2. Commands.** `[commands.*].env` may map a variable to `NAME.KEY`, where `NAME`
   is an `[envfiles]` entry and `KEY` a valid key name.
3. **Q3. The template.** `mi init`'s config template has a commented `[envfiles]`
   example, and still parses.

### Keys as secrets [A2, A3, A6]

4. **Q4. Names at task start.** For each entry the task may use, mi reads the file's key
   names. The read checks structure only (part 1's `read_env_file`), asks no
   confirmation, and drops what it read at once. Each key becomes a secret `NAME.KEY`
   with the entry's defaults and the key's own settings. A key added to the file is there
   at the next task; a key removed is gone. A key name over 64 characters isn't offered.

   Since names now reach the model's prompt and `list_secrets`, part 1's guard against a
   value pasted without a name widens: besides a mixed-case token, a name of 16 or more
   letters and digits with no underscore that holds a digit, or letters that seldom meet
   in English (a base32 2FA seed, a hex or base64 key), refuses the file, naming the line.
   Long one-word names (`DATABASEPASSWORD`) still read as names. *(Review round 1, #6;
   branch review round 4.)*
5. **Q5. Authorization.** A task's `secrets` list may name a `[secrets]` name, `NAME`
   (every key the file has at task start), or `NAME.KEY`. With no list, every configured
   secret and every key of every readable entry is authorized. A `NAME.KEY` the file
   doesn't have at task start is `unknown_secret`.
6. **Q6. An unreadable file** at task start (missing, not a regular file, too big, not
   UTF-8, or refused by B1's structure) offers none of its keys. A task whose `secrets`
   names it, as `NAME` or `NAME.KEY`, ends `needs_user`, giving the entry, the rule and
   the line number, never text from the file. Other secrets still work.
7. **Q7. Values on first use.** The first use of any key of an entry, after its
   confirmation, reads the file once (`read_env_file`) and keeps that read for the rest
   of the task. The key's value is mi's reading of its last assignment, after the key's
   value rules (B1). A key the file no longer has, or an empty value, is `not_found`. A
   key that breaks a value rule is `value_unreadable`, naming the rule and the line.
   So the file is read at most twice per task.
8. **Q8. Never model-visible.** A key is hidden from the model in both exposure modes
   (K1). It's never in `read_secret`'s enum.
9. **Q9. Confirmation by entry.** `confirm = true` on an entry, or
   `security.confirm_all`, asks once per entry per task, before the first value is read.
   The dialog names the entry. HTTP use of several keys of one entry asks once.
10. **Q10. Use.** `PLACEHOLDER` and the `auth` enum take `NAME.KEY`. The policy checks a
    key's slot and URLs as for any secret, so a key without its own `allow_urls` can't
    go to another key's URL. A command's `env` entry `NAME.KEY` is offered only when that
    key is authorized.
11. **Q11. `secrets_unused` and missed sites.** A use of `NAME.KEY` counts as a use of
    `NAME`, so a task given `secrets: ["NAME"]` that uses one of its keys isn't
    `secrets_unused`.

### Registration [B3 without digests]

12. **Q12. What is registered.** When a key's value is read, mi registers, with both
    scrubbers (in both exposure modes):
    - each reading of the final value (mi's, raw, Node's, godotenv's), labelled
      `NAME.KEY`, `NAME.KEY~raw`, `~node`, `~go`;
    - each line of 8 or more characters of a multi-line value, PEM armor lines
      (`-----BEGIN ...-----`, `-----END ...-----`) excepted, labelled `~line<N>`;
    - each reading of each overridden (earlier) assignment of the key, labelled
      `~old<N>`.

    Nothing is registered for a key in `public_keys`. A value (the final one, or an
    overridden one) whose raw text is under 4 characters isn't registered (F2), and nor is
    any form under 4 characters.
13. **Q13. For redaction only.** File values are registered with
    `Scrubber.add(..., literal=False)`:
    - `find(text)` skips them, so the policy's literal check never refuses a later URL,
      body or argument that holds a file word (`production`), and `_run_tool`'s
      `carried` never counts them;
    - `find(text, unchecked=True)` sees them. `scrub()`'s JSON-number path uses it, so a
      numeric value echoed as a JSON number is redacted;
    - `web._handle_text` withholds a response's credential that *is* a file value, whole
      (`Scrubber.unchecked_label`), as `[REDACTED]`, not a new `issued_N` handle (which
      would put the value back into the literal check). A credential that merely contains
      a file word (`access-production-...`) is still a handle. *(Branch review round 3.)*;
    - a form registered both ways keeps the checked (configured) name, whichever came
      first. A configured secret's literal check is never relabelled or weakened by a
      file holding the same token;
    - the literal check matches against checked forms only, so a longer file form can't
      hide a configured value inside it;
    - no low-entropy bookkeeping for unchecked names.

    Part 1's `envfile` tool registers the values its writes carry the same way, since
    they are file values too (B3).

### Operations on entries [D2, D9b]

14. **Q14. Entries are env files.** An entry's path counts as an env file for the
    operations, whatever its name (F5), as a `dotenv://` path does in part 1.
15. **Q15. `confirm` on operations.** Any operation (`keys` and `compare` included) on
    an entry's file, reached by any path resolving to it, asks first when the entry has
    `confirm = true`, as D9b says, before either file is read. The dialog names the entry.
    On the direct surfaces it's once per entry per invocation. On the model surface it's
    once per entry per task, shared with HTTP use (Q9), through a callback of its own, so
    no other dialog can answer for an entry. A denial reads and writes nothing, and ends
    with `needs_user` on every surface (the task ends, as a denied secret use does; the
    CLI exits 3), where part 1 returned a retryable `error`. `confirm_all` asks before
    every write, as in part 1, and that answer is never remembered. A successful operation
    on an entry counts as using it (Q11). An operation on a file that is no longer its
    entry's own (Q1's overlap, made by a link since the config loaded) is refused with
    `env_file_overlap` before anything is asked or read.
15b. **Q15b. No widening.** A `dotenv://` secret's key can't be copied or moved into an
    entry's file (`widens_secret`): as `NAME.KEY` it would go wherever the entry's keys
    may, past the secret's own `allow_urls` and `confirm`. *(Branch review round 1, #5.)*

### Listing [A7]

16. **Q16.** MCP `list_secrets` and `mi secrets list` show each entry with
    `"kind": "env_file"`, its path, description, key names (read now, structure only),
    URL rules (the entry's, and each key's own), slots, `public_keys` and `confirm`
    (true under `confirm_all` too). The CLI prints them under the entry's line.
    An unreadable file shows its error code and rule instead of keys. Never a value.

### Budget [A5]

17. **Q17. The catalog line.** An entry's keys are listed compactly, one line per entry:
    `- redfruit (env file: redfruit production secrets; keys: A, B, C): "auth":
    "redfruit.KEY" for URLs starting with https://api.supabase.com/`. A key whose URLs or
    slots differ from the entry's gets its own line, as a secret does.
18. **Q18. `MAX_CATALOG`** (12) counts the catalog's lines: an entry is one, not one per
    key, and a key with a line of its own (Q17) is one more. *(Review round 1, #2: counting
    the entry alone let own-line keys overflow the prompt.)* The `auth` enum still lists
    every usable key. It's the only slot enum (form and body slots take placeholders), and
    it reaches llama.cpp as `response_format`, a grammar, not as prompt tokens.
19. **Q19. The budget test.** A 40-key entry plus 11 secrets passes `check_inputs`
    (`make test`). Through the real path (`make test-model`), its first prompt, counted by
    the real model's tokenizer, fits tier-1 context with the output reserve; llama.cpp
    takes the 51-name `auth` grammar; and the real model sends the key the task names.
    Measured on qwen3.5-4b: 1,172 tokens of 4,096.

### Wipe [B2]

20. **Q20.** At task end, on every exit path, the broker wipes each key's `SecretValue`
    and drops its per-task file reads. Python strings can't be zeroed, which
    THREAT_MODEL.md already states.

## Design choices within the approved spec

- **Key secrets are `SecretSpec`s built per task**, named `NAME.KEY`, with
  `ref = "envfile://NAME#KEY"` (internal; `envfile` isn't a store scheme, so a
  `[secrets]` entry can't use it) and `model_visible = False`. The TaskRunner builds the
  task's table (configured secrets plus key secrets) and hands it to the broker and the
  policy. Everything downstream (`check_slot`, enums, `auth_header`, redirects) works on
  it unchanged.
- **A dotted name is a key.** `[secrets]` names can't hold a dot, so `NAME.KEY` splits on
  its first dot. That's how the catalog groups keys, how `MAX_CATALOG` counts an entry
  once, and how a use of a key counts for its entry.
- **Tests go in a new `tests/test_envfile_keys.py`**, not `test_agent.py`. Another session
  is changing `test_agent.py` and the prompts in parallel, and a separate file keeps the
  merge small.

## Threat-model delta (part 2)

THREAT_MODEL.md's "Env-file operations: accidents, not attacks" section widens to
`[envfiles]`:
- **D1's scope** now includes `[envfiles]` keys used over HTTP and in a command's `env`.
- **What holds:** K1 and K2 for every key; G1 for keys (`allow_urls` and slots, checked
  as for any secret); confirmation per entry.
- **What doesn't:** the literal check doesn't cover file values (D1, dropped item 2). A
  model that typed a file value literally wouldn't be stopped; it never sees one.
- **New residuals:** `public_keys` and values under 4 characters aren't redacted. A
  server or program that transforms a value defeats exact matching. A value straddling
  an HTTP response's or a command's output cap leaves a prefix, as it does today for
  `[secrets]` (part 3's C8 fixes commands). The file text read to find a value is a
  Python string: dropped at task end, not zeroed (B2's "wipeable buffers" can't hold).

## Proof

- `make test`, `make lint` and `make test-model` pass.
- Guard deletions, each on a scratch commit and reverted, each failing its test:
  - Q13's `literal=False` skip in `find()`;
  - Q13's `unchecked=True` on the number path;
  - Q13's checked-name precedence for a shared form;
  - Q18's entry counted once;
  - Q1's per-key list replacing, not narrowing;
  - Q9's confirmation keyed by entry;
  - Q6's `needs_user` when a named file is unreadable;
  - Q8's forced `model_visible = False`;
  - Q15's entry confirmation on an operation reached by path;
  - Q11's entry mapping in the missed-sites check;
  - Q18's own-line keys counted;
  - Q1's `dotenv://` overlap refusal;
  - Q4's one-case pasted-value rule;
  - Q12's lines, overridden values and `public_keys`;
  - Q13's `_handle_text` check, the tool's `literal=False`, and the literal check's
    checked-only pattern.

  - branch review round 1's: two entries on one file, `confirm` under `confirm_all` in
    the listing, `confirm_all` never remembered, `widens_secret`, the entry dialog before
    any read of a write (copy, move, set), each parser's reading (raw, node, go), the
    dialog's logged tool name, and `parse` leaving its input alone.

  - branch review round 2's: a write as a use of `NAME.KEY`, files matched by identity,
    the cross-origin redirect rule for a dotted name, and the CLI's error code;
  - round 3's: one file there and one not are two files, the overlap checked at task
    start and at first use, and a file value withheld only whole;
  - round 4's: the letters-only name rule, the entry-against-entry overlap at task time,
    a public key not registered by an operation, and a denial ending the task;
  - round 5's: an operation on a file two entries share since load is refused.

  46 deletions in all, last run together on 2026-12-18. Each failed its test (pytest
  exit 1, not a collection error).

## Not in part 2, and not in part 3 either

spec.md D2 says a file may be named by its entry's name (`from: "redfruit"`), and E2 and E3
let the model's tool see and ground an entry name in the task text. Part 1 couldn't build
that, since `[envfiles]` didn't exist, and it isn't in part 3's list. Part 2 makes an
entry's file reachable by any path (Q14, Q15) but not by name. It's a follow-up on the
operations surface, with its own eval runs, since it changes what the model may write.
*Built after part 2: [followups-plan.md](./followups-plan.md).*

## Flagged concerns

None new. Every decision here follows spec.md and the user's answers.
