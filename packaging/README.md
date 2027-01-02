# Packaging

mi is published on PyPI as **`mi-subagent`**. The command it installs is `mi`. PyPI refuses
`mi-bot` as too similar to the existing `mlbot`: its name check drops `-`, `_` and `.` and
reads `i` and `l` as `1`, so both become `m1b0t` (spec amendment A13).

| Channel | Command | Status |
|---|---|---|
| uv (any OS) | `uvx mi-subagent init`, or `uv tool install mi-subagent` | on PyPI since 0.1.0 (`release.yml`) |
| pipx (any OS) | `pipx install mi-subagent` | on PyPI since 0.1.0 |
| Homebrew (macOS, Linux) | `brew install theralabs/tap/mi-subagent` | formula in `homebrew/`; needs a tap repo and the sdist sha256 at release |
| winget (Windows) | `winget install astral-sh.uv` then `uv tool install mi-subagent` | see below |

**Why no native winget manifest in v0.1:** winget installs an installer or a portable
executable, and mi is a Python package with no native build. The supported Windows path
is winget for `uv` (an official package), then one `uv` command. A native winget package
needs a standalone, signed `mi.exe` (e.g. a frozen build). That is a follow-up, kept out
so that v0.1 adds no build-time machinery that must itself be audited.

## How a release happens

Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`. No PyPI token is stored
anywhere: PyPI trusts this one workflow through
[trusted publishing](https://docs.pypi.org/trusted-publishers/).

1. **verify**:
   - the tag equals `v` + the version in `pyproject.toml`, and `mi_bot.__version__` agrees
     (`scripts/check_release.py`);
   - the tagged commit is on `main`;
   - `uv sync --locked`, then `make test`;
   - every registry pin still matches its provider (`scripts/pin_registry.py --check`).
2. **tests** and **model-eval**, beside verify: the tests on every OS and every supported
   Python (`tests.yml`; a pull request runs one Python per OS), and the full eval suite
   (`model-eval.yml`). To find a failure before the tag exists, first run
   `gh workflow run tests.yml --ref main`.
3. **build**, once all three pass: `uv build`, check that `dist/` holds exactly that
   version's sdist and wheel, run `mi --version` from the wheel.
4. **publish**: waits in the `pypi` environment for a reviewer's approval, then uploads
   with an attestation.
5. **mcp-registry**: once PyPI serves the version, lists it in the
   [official MCP registry](https://registry.modelcontextprotocol.io) from `server.json`. The
   registry trusts this repo's OIDC token, so nothing is stored here either. It also looks for
   the `mcp-name:` comment in the README on PyPI, so `scripts/check_release.py` refuses a
   release without it. If only this job fails, re-run it: the PyPI release stands.

The sdist is an allowlist (`[tool.hatch.build.targets.sdist]` in `pyproject.toml`), so a
local build can't ship a stray `.env` or another worktree. `tests/test_packaging.py` holds
it there.

## One-time setup (the maintainer's, with their own accounts)

Both were done on 2026-12-20, before 0.1.0; the steps stay here for a fork or a rebuild.
The first upload turned the pending publisher into the project's trusted publisher.

Do both before the first tag. If the `pypi` environment doesn't exist when the workflow
runs, GitHub creates it with no protection at all.

### 1. On pypi.org: add a pending publisher

A pending publisher lets the first run of `release.yml` create the project. It doesn't
reserve the name: if someone else registers `mi-subagent` first, PyPI deletes it. So add it
shortly before the first release.

1. Sign in at <https://pypi.org>. The account needs a verified email and two-factor
   authentication.
2. Open <https://pypi.org/manage/account/publishing/> (your account menu, then
   **Publishing**).
3. Under **Add a new pending publisher**, choose the **GitHub** tab and fill in:
   - **PyPI Project Name:** `mi-subagent`
   - **Owner:** `TheRaLabs`
   - **Repository name:** `mi`
   - **Workflow name:** `release.yml`
   - **Environment name:** `pypi`
4. Click **Add**. The publisher is listed under **Pending publishers**.

If the form says the name is "too similar to an existing project", the name check has
found a new collision. Stop, and pick another name.

### 2. On GitHub: create the `pypi` environment

GitHub offers required reviewers only on public repositories, unless the plan is
Enterprise. Tag rules need a public repo, or Pro or Team. So do this once the repo is public.

1. Open <https://github.com/TheRaLabs/mi/settings/environments> (**Settings**, then
   **Environments**) and click **New environment**.
2. **Name:** `pypi`. Click **Configure environment**.
3. Under **Deployment protection rules**, tick **Required reviewers** and add the
   maintainer account(s). Leave **Prevent self-review** unticked if you're the only
   maintainer, or nobody can approve.
4. Under **Deployment branches and tags**, choose **Selected branches and tags**, then
   **Add deployment branch or tag rule**: **Ref type** `Tag`, **Name pattern** `v*`,
   **Add rule**.
5. Click **Save protection rules**. Add no secrets: trusted publishing needs none.

The same from a terminal (it needs the repo public, as above):

```bash
GH_TOKEN=$(gh auth token -u TheRaLabs) gh api -X PUT repos/TheRaLabs/mi/environments/pypi --input - <<EOF
{"reviewers": [{"type": "User", "id": $(GH_TOKEN=$(gh auth token -u TheRaLabs) gh api users/TheRaLabs --jq .id)}],
 "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
EOF
```

```bash
GH_TOKEN=$(gh auth token -u TheRaLabs) gh api -X POST repos/TheRaLabs/mi/environments/pypi/deployment-branch-policies -f name='v*' -f type=tag
```

## Release checklist

1. On a branch from fresh `main`, bump the version in `pyproject.toml`,
   `src/mi_bot/__init__.py`, `server.json` (twice), `tests/test_cli.py`
   (`test_version_and_help`) and `packaging/homebrew/mi-subagent.rb` (`url` and `test`), then
   run `uv lock`.
   `git grep -n 'X\.Y\.Z'` finds them. In `CHANGELOG.md`, move what is under Unreleased
   to a section for the version, and check that every merged PR a user would notice is there.
   In `README.md`, take out what the last version on PyPI doesn't have yet (step 2 refuses it).
2. Run `make test`, `make lint`, `make test-model`, `uv run python
   scripts/pin_registry.py --check` and `uv run python scripts/check_release.py vX.Y.Z`.
   Merge the PR.
3. Tag the merge on `main` and push only the tag:

   ```bash
   git fetch origin main && git tag -a vX.Y.Z origin/main -m "mi X.Y.Z" && git push origin vX.Y.Z
   ```

4. Open the **release** run under **Actions**. When **verify** and **build** are green,
   click **Review deployments**, tick `pypi` and click **Approve and deploy**.
5. Check the result. <https://pypi.org/project/mi-subagent/> should show the version, with
   the README rendered. Then, from a shell outside the repo, run `uvx mi-subagent --version`.
   <https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.TheRaLabs/mi>
   should list it too.
6. Homebrew, in the tap repo (`TheRaLabs/homebrew-tap`; create it the first time):
   - copy `packaging/homebrew/mi-subagent.rb` to `Formula/mi-subagent.rb`;
   - set `url` to the new version's sdist;
   - set `sha256` to its digest:
     `curl -sL https://files.pythonhosted.org/packages/source/m/mi-subagent/mi_subagent-X.Y.Z.tar.gz | shasum -a 256`.
     It's also on the PyPI page under **Download files**.
   - set the formula's `test` to the new version;
   - then `brew install --build-from-source theralabs/tap/mi-subagent && brew test mi-subagent`.
7. The plugin for Claude Code. `plugins/mi` runs one version of mi, by the hash of its file on PyPI, so it can only get
   the new one now. Until then, whoever has the plugin stays on the version before:
   - in `plugins/mi`, run `uv add --no-sync mi-subagent==X.Y.Z`, which changes `pyproject.toml` and `uv.lock`;
   - set `version` in `.claude-plugin/plugin.json` to X.Y.Z;
   - see it start, with the options of `.mcp.json`. This ends without an error:

     ```bash
     uv run --directory plugins/mi --frozen --isolated --no-dev --no-build --no-config --no-python-downloads server.py </dev/null
     ```

   - run `claude plugin validate --profile directory plugins/mi`, and merge that in a PR.
   If this is forgotten, `check_release.py` refuses the next release.

A release is permanent: PyPI never lets a version number be reused, even after deleting it.
If something is wrong after the upload, yank that version on PyPI and release a new one. Write `yanked` in its heading in
`CHANGELOG.md`, as in `## 0.5.0 (2027-01-05, yanked)`: then the plugin may stay on the version before it.
