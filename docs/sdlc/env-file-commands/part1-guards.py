"""Delete each guard in turn; its test must fail. Every file is restored afterwards.

Run from the repo root: python3 guards.py
"""

import subprocess
import sys
from pathlib import Path

EF = "src/mi_bot/envfiles.py"
TOOL = "src/mi_bot/tools/envfile.py"
AGENT = "src/mi_bot/agent.py"
SCRUB = "src/mi_bot/scrub.py"
CLI = "src/mi_bot/cli.py"

T_EF = "tests/test_envfiles.py"
T_SURF = "tests/test_envfile_surfaces.py"

GUARDS = [
    (
        "P1 stray line refuses the file",
        EF,
        "            if isinstance(item, _Stray):\n                raise EnvFileError(",
        "            if isinstance(item, _Stray):\n                continue\n                raise EnvFileError(",
        f"{T_EF}::test_a_file_with_a_bad_line_is_refused_with_its_line_and_no_text",
    ),
    (
        "P5 CRLF written back",
        EF,
        '        text = text.replace("\\n", "\\r\\n")',
        "        pass",
        f"{T_EF}::test_crlf_and_a_bom_survive_a_write_and_a_mix_is_not_written",
    ),
    (
        "P7 same_file",
        EF,
        "    if dst_path == src_path:",
        "    if False:",
        f"{T_EF}::test_moving_a_key_onto_its_own_file_is_refused_even_with_overwrite",
    ),
    (
        "P10 verify before delete",
        EF,
        "        if written is None or _fingerprint(written) != expected:\n            raise OpError(",
        "        if False:\n            raise OpError(",
        f"{T_EF}::test_move_keeps_the_source_when_the_copy_does_not_verify",
    ),
    (
        "P11 set writes only a safe form",
        EF,
        "    for form in (f\"'{value}'\", f'\"{double}\"'):",
        "    return f\"'{value}'\"\n    for form in ():",
        f"{T_EF}::test_no_form_is_offered_for_a_value_parsers_read_differently",
    ),
    (
        "P11 nothing written that would not read back",
        EF,
        "    if value is not None and set(_three(after).values()) != {value}:",
        "    if False:",
        f"{T_EF}::test_text_that_would_not_read_back_is_never_written",
    ),
    (
        "P13 git guard runs",
        EF,
        "    directory = path.parent\n    dotgit = any(",
        "    return\n    directory = path.parent\n    dotgit = any(",
        f"{T_EF}::test_a_destination_git_would_commit_is_refused",
    ),
    (
        "P13 fails closed in a repo git can't read",
        EF,
        '        if inside.returncode != 0 or inside.stdout.strip() != "true":\n            if dotgit:\n                raise unavailable',
        '        if inside.returncode != 0 or inside.stdout.strip() != "true":\n            if False:\n                raise unavailable',
        f"{T_EF}::test_a_repo_git_cannot_read_is_not_written",
    ),
    (
        "P13 GIT_* removed",
        EF,
        '    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}',
        "    env = dict(os.environ)",
        f"{T_EF}::test_an_inherited_git_dir_does_not_answer_for_the_destination",
    ),
    (
        "P14 the lock",
        EF,
        "        with _LOCK:",
        "        with __import__('contextlib').nullcontext():",
        f"{T_EF}::test_two_parallel_copies_into_one_file_both_land",
    ),
    (
        "P15 confirm_all asks",
        EF,
        "    if wanted:",
        "    if False:",
        f"{T_EF}::test_confirm_all_asks_before_a_write_and_a_no_writes_nothing",
    ),
    (
        "P19 the operation is the one asked for",
        TOOL,
        "    if not _VERBS[op].search(task):",
        "    if False:",
        f"{T_SURF}::test_a_write_the_request_did_not_ask_for_writes_and_asks_nothing",
    ),
    (
        "P19 key grounding",
        TOOL,
        "    if not loosely:\n        raise ungrounded",
        "    return key\n    if not loosely:\n        raise ungrounded",
        f"{T_SURF}::test_a_key_not_in_the_request_writes_nothing",
    ),
    (
        "P19 resolved-path grounding",
        TOOL,
        "    if given in tokens:\n        return given",
        "    return given",
        f"{T_SURF}::test_a_path_one_level_off_writes_nothing",
    ),
    (
        "P19 cwd never grounds",
        TOOL,
        '    context_values = [v for v in _strings(state.get("context") or {}, skip="cwd")]',
        '    context_values = [v for v in _strings(state.get("context") or {}, skip="")]',
        f"{T_SURF}::test_cwd_alone_does_not_ground_a_destination",
    ),
    (
        "P19 direction",
        TOOL,
        "        if not _direction_ok(task, src_token, dst_token):",
        "        if False:",
        f"{T_SURF}::test_a_swapped_copy_with_overwrite_writes_nothing",
    ),
    (
        "P19 overwrite",
        TOOL,
        '    if args.get("overwrite") and not _OVERWRITE.search(task):',
        "    if False:",
        f"{T_SURF}::test_the_tool_itself_refuses_an_overwrite_the_request_did_not_ask_for",
    ),
    (
        "P18 offered only when an env file is named",
        AGENT,
        'if t.available(catalog) and (t.name != "envfile" or mentions)',
        "if t.available(catalog)",
        f"{T_SURF}::test_the_tool_is_offered_only_when_the_task_names_an_env_file",
    ),
    (
        "P20 the y/N on a terminal",
        CLI,
        '        return sys.stdin.readline().strip().lower() in ("y", "yes")',
        "        return True",
        f"{T_SURF}::test_ask_on_a_terminal_asks_and_a_no_writes_nothing",
    ),
    (
        "P22 status restored after the scrub",
        AGENT,
        '        contract["status"] = outcome.status\n',
        "",
        f"{T_SURF}::test_a_moved_value_is_redacted_and_the_status_survives_it",
    ),
    (
        "P22 mi's own keys kept",
        SCRUB,
        "                key = k if k in OWN_KEYS else self.scrub_text(str(k), result)",
        "                key = self.scrub_text(str(k), result)",
        f"{T_SURF}::test_a_moved_value_is_redacted_and_the_status_survives_it",
    ),
    (
        "P22 a written value is registered",
        TOOL,
        "            if len(value) >= MIN_REGISTERED:",
        "            if False:",
        f"{T_SURF}::test_a_moved_value_is_redacted_and_the_status_survives_it",
    ),
]


def main() -> int:
    bad = []
    for name, path, old, new, test in GUARDS:
        f = Path(path)
        original = f.read_text()
        if original.count(old) != 1:
            print(f"SETUP   {name}: the guard text matches {original.count(old)} times")
            bad.append(name)
            continue
        f.write_text(original.replace(old, new))
        try:
            r = subprocess.run(
                ["uv", "run", "pytest", "-q", "-x", test], capture_output=True, text=True
            )
        finally:
            f.write_text(original)
        verdict = "ok      " if r.returncode != 0 else "SURVIVED"
        print(f"{verdict}{name}  ({test.split('::')[1]})")
        if r.returncode == 0:
            bad.append(name)
    print(f"\n{len(GUARDS) - len(bad)}/{len(GUARDS)} guards proven")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
