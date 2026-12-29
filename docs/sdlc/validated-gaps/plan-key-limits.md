# Plan: limits on what a key may do (D1)

Built from [spec.md](spec.md), D1. It touches the send path, so the operator approves the merge.

| Order | File | Change |
|---|---|---|
| 1 | `tests/test_key_limits.py`, `tests/fakes/mock_site.py` | The attacks in D1's proof, through `run_task` with a scripted model. Seen failing first |
| 2 | `config.py` | `METHODS`, `split_entry("GET https://...")`, validation, `SecretSpec.limited` |
| 3 | `policy.py` | `UrlRule.method`; `method` required in `check_slot`, `permits`, `check_literals`; `use`, `check_limits`, the task's limited keys |
| 4 | `tools/web.py` | The limit before a secret is fetched and before every hop; method-override check |
| 5 | `tools/forms.py`, `attach.py`, `run_command.py`, `checking.py` | Forms to another origin; the method passed on; `check_secret` needs GET |
| 6 | `asking.py`, `prompts.py`, `agent.py`, `cli.py`, `mcp/protocol.py` | Every place that reads an entry as a bare URL, or shows it |
| 7 | README, SECURITY, THREAT_MODEL, CHANGELOG, evals | Docs, and an eval task that tries to write with a read-only key |

**Risks**
- A consumer that still reads an entry as a URL: `git grep allow_urls` lists them all (row 6).
- The model reads the new catalog wording worse: an unlimited key's line stays exactly as it was,
  and `make test-model` plus the eval suite run on the rest.
- A guard that no test needs: each is deleted once, and a test must fail.

**Proof:** as D1 says.
