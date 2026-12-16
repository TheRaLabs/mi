"""Delete each guard in turn; its test must fail. Every file is restored afterwards.

Run from the repo root: python3 docs/sdlc/env-file-commands/part1-guards.py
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
T_CONF = "tests/test_confirm.py"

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
        "    if not _asks(_VERBS[op], task):",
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
        '    if args.get("overwrite") and not _asks_overwrite(task):',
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
    (
        "review 4: cwd must be absolute",
        EF,
        "        if not base.is_absolute():  # else it would resolve against mi's own directory",
        "        if False:",
        f"{T_EF}::test_a_relative_cwd_is_refused",
    ),
    (
        "review 5: a move says when the source kept its key",
        EF,
        '        except OSError:\n            raise OpError("source_not_removed",',
        '        except ZeroDivisionError:\n            raise OpError("source_not_removed",',
        f"{T_EF}::test_a_move_whose_source_cannot_be_rewritten_says_the_copy_landed",
    ),
    (
        "review 6: a file changed meanwhile is not overwritten",
        EF,
        "    _unchanged(dst_path, dst)  # the question may have waited while someone edited a file",
        "    pass",
        f"{T_EF}::test_a_file_edited_while_mi_waited_is_not_overwritten",
    ),
    (
        "review 8: a cancelled dialog is cancelled",
        EF,
        '    except PromptCancelled:\n        raise OpError("cancelled",',
        '    except ZeroDivisionError:\n        raise OpError("cancelled",',
        f"{T_EF}::test_a_cancelled_value_dialog_writes_nothing_and_says_so",
    ),
    (
        "review 8: the dialog outlives its own timeout",
        "src/mi_bot/confirm.py",
        "    limit = HIDDEN_TIMEOUT + 5",
        "    limit = TIMEOUT + 5",
        f"{T_CONF}::test_the_value_dialog_gets_longer_than_its_own_timeout",
    ),
    (
        "review 8: a cancel is not 'no dialog'",
        "src/mi_bot/confirm.py",
        "        raise PromptCancelled()\n    value = proc.stdout",
        "        return None\n    value = proc.stdout",
        f"{T_CONF}::test_a_cancelled_value_dialog_is_not_no_dialog",
    ),
    (
        "review 11: the zenity dialog says what it is for",
        "src/mi_bot/confirm.py",
        '"--entry", "--hide-text", "--title=mi", f"--text={text}",',
        '"--password", "--title=mi",',
        f"{T_CONF}::test_the_value_dialog_on_linux_says_what_it_is_for",
    ),
    (
        "review 10: a value-shaped name refuses the file",
        EF,
        "            if _looks_like_a_value(item.key):",
        "            if False:",
        f"{T_EF}::test_a_value_pasted_without_a_name_refuses_the_file",
    ),
    (
        "review 7: a task naming a command keeps every tool",
        AGENT,
        "            and not names_command\n",
        "",
        f"{T_SURF}::test_a_task_naming_a_command_keeps_run_command",
    ),
    (
        "review 13: mi's own data.error restored",
        AGENT,
        '            contract["data"]["error"] = code',
        "            pass",
        f"{T_SURF}::test_mi_codes_survive_a_registered_value_inside_them",
    ),
    (
        "review nit: .env is no key ENV",
        TOOL,
        '    pattern = rf"(?<![\\w./-]){re.escape(word)}(?![\\w/-])"',
        '    pattern = rf"(?<![A-Za-z0-9_]){re.escape(word)}(?![A-Za-z0-9_])"',
        f"{T_SURF}::test_dot_env_does_not_ground_a_key_named_env",
    ),
    (
        "review nit: prod.env names an env file",
        TOOL,
        'r"(?<![\\w.])\\.env\\b|[\\w-]\\.env\\b|',
        'r"(?<![\\w.])\\.env\\b|',
        f"{T_SURF}::test_a_name_like_prod_env_is_an_env_file",
    ),
    (
        "review 12: the eval sees another file change",
        "src/mi_bot/evals/runner.py",
        "    return all(before.get(rel) == after.get(rel) for rel in others)",
        "    return True",
        "tests/test_eval_runner.py::test_the_envfile_effect_sees_any_other_file_change",
    ),
    (
        "P7 same_file (string and file identity)",
        EF,
        "        src_path.exists() and dst_path.exists() and os.path.samefile(src_path, dst_path)",
        "        False",
        f"{T_EF}::test_two_names_for_one_file_are_the_same_file",
    ),
    (
        "P7 same_file, the plain case",
        EF,
        "    if dst_path == src_path or (",
        "    if False and (",
        f"{T_EF}::test_moving_a_key_onto_its_own_file_is_refused_even_with_overwrite",
    ),
    (
        "re-review N4: a missing source is unreadable, not internal",
        EF,
        "        src_path.exists() and dst_path.exists() and os.path.samefile(src_path, dst_path)",
        "        dst_path.exists() and os.path.samefile(src_path, dst_path)",
        f"{T_EF}::test_a_missing_source_is_unreadable_not_internal",
    ),
    (
        "review 1: direction read by its words",
        TOOL,
        "    if ws in _STRONG_DESTINATION or wd in _STRONG_SOURCE:\n        return False",
        "    if False:\n        return False",
        f"{T_SURF}::test_to_x_from_y_is_read_by_its_words_not_its_order",
    ),
    (
        "re-review N2: a path is found as a word, not inside another",
        TOOL,
        "    m = re.search(_BEFORE + re.escape(token) + _AFTER, task)",
        "    m = None",
        f"{T_SURF}::test_direction_reads_quoted_prefixed_and_in_phrased_paths",
    ),
    (
        "review 2: a negated word grounds nothing",
        TOOL,
        "        if not _NEGATION.search(text, start, m.start()):",
        "        if True:",
        f"{T_SURF}::test_a_negated_word_grounds_nothing",
    ),
    (
        "re-review N3: a negation anywhere earlier in the clause",
        TOOL,
        "        start = max((c.end() for c in _CLAUSE_END.finditer(text, 0, m.start())), default=0)",
        "        start = max(0, m.start() - 12)",
        f"{T_SURF}::test_a_negated_verb_in_its_clause_grounds_nothing",
    ),
    (
        "re-review N1: a macOS give-up is a cancel",
        "src/mi_bot/confirm.py",
        '    "if gave up of r then error number -128",',
        "",
        f"{T_CONF}::test_the_macos_value_dialog_turns_a_give_up_into_a_cancel",
    ),
    (
        "re-review N1: macOS no-session is not a cancel",
        "src/mi_bot/confirm.py",
        '        if sys.platform == "darwin" and "-128" not in (proc.stderr or ""):',
        "        if False:",
        f"{T_CONF}::test_macos_cancel_and_no_session_are_told_apart",
    ),
    (
        "re-review N5: set re-checks the file after the value",
        EF,
        "    _unchanged(path, env)\n",
        "",
        f"{T_EF}::test_set_does_not_overwrite_a_file_edited_while_the_value_was_typed",
    ),
    (
        "re-review N5: a move re-checks its source",
        EF,
        "        _unchanged(src_path, src)\n",
        "        pass\n",
        f"{T_EF}::test_a_move_does_not_rewrite_a_source_edited_while_mi_waited",
    ),
    (
        "re-review 3, 1: in and of decide nothing",
        TOOL,
        '_STRONG_SOURCE = ("from",)',
        '_STRONG_SOURCE = ("from", "in", "of")',
        f"{T_SURF}::test_weak_words_on_both_sides_leave_the_order_to_decide",
    ),
    (
        "re-review 3, 2: FOLDER/NAME grounds the NAME in FOLDER",
        TOOL,
        "        if path is not None and path == joined:\n            return folder",
        "        if False:\n            return folder",
        f"{T_SURF}::test_the_env_in_a_folder_means_that_folders_file",
    ),
    (
        "re-review 3, 2: NAME or FOLDER alone is refused",
        TOOL,
        "            if (given == part or path == _resolve(part, cwd)) and _only_in_pairs(part, task):",
        "            if False:",
        f"{T_SURF}::test_the_env_in_a_folder_means_that_folders_file",
    ),
    (
        "re-review 3, 2: only where the task writes it only in the phrase",
        TOOL,
        "        if not (as_name or as_folder):\n            return False",
        "        if False:\n            return False",
        f"{T_SURF}::test_the_env_in_a_folder_means_that_folders_file",
    ),
    (
        "re-review 3, 3: any negation keeps overwrite unasked",
        TOOL,
        "    return _OVERWRITE.search(text) is not None and _ANY_NEGATION.search(text) is None",
        "    return _asks(_OVERWRITE, text)",
        f"{T_SURF}::test_any_negation_in_the_task_keeps_overwrite_ungrounded",
    ),
    (
        "re-review 3, 4: a conjunction ends a clause",
        TOOL,
        '|\\b(?:so|and|then|but|because)\\b", re.IGNORECASE)',
        '", re.IGNORECASE)',
        f"{T_SURF}::test_a_negation_in_an_earlier_clause_leaves_the_verb_asked",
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
