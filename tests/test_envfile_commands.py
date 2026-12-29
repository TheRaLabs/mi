"""Part 3: a configured command takes an [envfiles] entry, over stdin or as variables.

End to end through TaskRunner.run with the scripted model, on part 2's Box: an `app` entry
whose file holds `TOKEN=<canary>` and `OTHER=other-value-2`. Spec:
docs/sdlc/env-file-commands/part3-spec.md (S1-S13).
"""

import hashlib
import os
import random
import string
import sys

import pytest
from test_envfile_keys import make_box

from fakes import HERE
from fakes.model import act, http
from mi_bot.config import parse
from mi_bot.policy import PolicyError
from mi_bot.scrub import Scrubber
from mi_bot.secrets.broker import SecretBroker
from mi_bot.uses import Uses

FAKE = [str(HERE / "fake_cmd.py")]
posix = pytest.mark.skipif(os.name != "posix", reason="POSIX: /dev/stdin and sessions")


def push(env_file=None, prefix=(), **extra) -> dict:
    """A [commands.push] entry: the fake program, given the app's env file."""
    command = {
        "path": sys.executable, "args_prefix": [*FAKE, *prefix],
        "description": "pushes the app's env file",
        "env_file": env_file or {"file": "app", "via": "stdin"}, **extra,
    }  # fmt: skip
    return {"commands": {"push": command}}


def plain() -> dict:
    return {"path": sys.executable, "args_prefix": FAKE, "description": "a plain program"}


def call(*args, command="push") -> dict:
    return {"action": "run_command", "args": {"command": command, "args": list(args)}}


def ran(b, *args, **kw) -> dict:
    """One call, then finish with its result: the observation, as the result carries it."""
    b.run([call(*args), act("finish", summary="ran", return_last_result=True)], **kw)
    return b.result["data"].get("result", {})


@pytest.fixture
def box(tmp_path, canary):
    made = []

    def make(**kw):
        root = tmp_path / f"box{len(made)}" if made else tmp_path  # a second box: its own
        root.mkdir(exist_ok=True)
        b = make_box(root, canary, **kw)
        made.append(b)
        return b

    yield make
    for b in made:
        b.close()


# ------------------------------------------------------------------ S6: via = "stdin"

TEXT = (
    "# the app's keys\n"
    "abc=abc\n"
    "export X=export\n"
    'PEM="line one\nline two"  # a multi-line value\n'
    "\n"
    "TOKEN=abc123 # sk_live_old, was abc123\n"
    "   # an indented comment\n"
    "LAST='quoted # not a comment' # but this is\n"
)
BLANKED = (  # by hand, not by the code under test
    "\n"
    "abc=abc\n"
    "export X=export\n"
    'PEM="line one\nline two"\n'
    "\n"
    "TOKEN=abc123\n"
    "\n"
    "LAST='quoted # not a comment'\n"
)


def test_stdin_carries_the_file_with_every_comment_blanked(box):
    b = box(top=push())
    b.file.write_text(TEXT)
    res = ran(b, "stdin-is", hashlib.sha256(BLANKED.encode()).hexdigest())
    assert res["exit_code"] == 0, res
    assert "stdin_matches: True lines: 9" in res["stdout"]
    keys = ["abc", "X", "PEM", "TOKEN", "LAST"]
    assert res["env_file"] == {"file": "app", "keys": keys, "public_keys": []}


def test_a_commented_out_credential_never_reaches_the_program(box, canary):
    # lowercase letters, no label: only the blanking keeps it out of what the model sees,
    # since the observation's scrubber has no heuristic pass and it isn't a value
    old = "".join(random.choice(string.ascii_lowercase) for _ in range(24))
    b = box(top=push())
    b.file.write_text(f"# OLD={old}\nTOKEN={canary}  # was {old}\n")
    res = ran(b, "stdin-echo")
    assert res["stdout"] == "\nTOKEN=[REDACTED]\n"
    assert not b.shown(old)
    b.assert_no_leak()


@posix
def test_the_env_file_placeholder_reads_stdin(box):
    b = box(top=push(prefix=("cat", "{env_file}")))
    res = ran(b)
    assert res["stdout"] == "TOKEN=[REDACTED]\nOTHER=[REDACTED]\n"
    b.assert_no_leak()


# an uncaught exception in the writer thread would be a warning: make it fail the test
@pytest.mark.filterwarnings("error::pytest.PytestUnhandledThreadExceptionWarning")
def test_a_program_that_exits_without_reading_its_stdin_is_fine(box, canary, capfd):
    b = box(top=push())
    big = "".join(random.choice(string.ascii_letters) for _ in range(300_000))  # past a pipe
    b.file.write_text(f"TOKEN={canary}\nBIG={big}\n")
    res = ran(b, "exit")
    assert res["exit_code"] == 0 and res["stdout"] == "bye\n"
    assert "Traceback" not in capfd.readouterr().err  # the broken pipe was expected


@posix
def test_nothing_is_written_to_disk(box):
    b = box(top=push())
    res = ran(b, "ls")
    assert res["stdout"] == "cwd: [] tmp: []\n"  # the program's own directory: empty
    assert sorted(p.name for p in b.dir.iterdir()) == [".env"]


def test_stdin_needs_every_value_readable(box, canary, tmp_path):
    mark = tmp_path / "started"
    b = box(top=push())
    b.file.write_text(f"TOKEN={canary}\nGREETING=hi-$USER\n")
    b.run([call("mark", str(mark), "exit"), act("finish", summary="x")])
    assert b.trace.tool_errors == ["value_unreadable"]
    assert not mark.exists()  # the program never started


# --------------------------------------------------------------------- S7: via = "env"


def test_env_hands_over_the_listed_keys_only(box, canary):
    b = box(top=push({"file": "app", "via": "env", "keys": ["TOKEN"]}))
    b.file.write_text(f"TOKEN={canary}\nOTHER=other-value-2\nGREETING=hi-$USER\n")
    res = ran(b, "vars", "TOKEN", "OTHER")  # GREETING's $ matters only if it's handed over
    assert res["stdout"] == "TOKEN=[REDACTED]\nOTHER=<unset>\n"
    assert res["env_file"] == {"file": "app", "keys": ["TOKEN"], "public_keys": []}
    b.assert_no_leak()


def test_env_without_keys_hands_over_every_key(box):
    b = box(entry={"public_keys": ["OTHER"]}, top=push({"file": "app", "via": "env"}))
    res = ran(b, "vars", "TOKEN", "OTHER")
    assert res["stdout"] == "TOKEN=[REDACTED]\nOTHER=other-value-2\n"  # OTHER is public
    assert res["env_file"] == {"file": "app", "keys": ["TOKEN", "OTHER"], "public_keys": ["OTHER"]}


def test_a_listed_key_the_file_lacks_starts_nothing(box, tmp_path):
    mark = tmp_path / "started"
    b = box(top=push({"file": "app", "via": "env", "keys": ["TOKEN", "NOPE"]}))
    b.run([call("mark", str(mark), "exit"), act("finish", summary="x")])
    assert b.trace.tool_errors == ["env_file_key_missing"]
    assert not mark.exists()


@pytest.mark.parametrize("line", ["PATH=/tmp/evil", "ld_preload=/tmp/evil.so", "Home=/tmp/x"])
def test_a_file_key_that_would_replace_a_variable_mi_sets_starts_nothing(box, tmp_path, line):
    mark = tmp_path / "started"
    b = box(top=push({"file": "app", "via": "env"}))
    b.file.write_text(f"TOKEN=abcdefgh\n{line}\n")
    b.run([call("mark", str(mark), "exit"), act("finish", summary="x")])
    assert b.trace.tool_errors == ["env_file_key_refused"]
    assert not mark.exists()


# ---------------------------------------------------------- S9, S10: what comes back


LONG_KEY = "LONG_" + "NAME_" * 12  # 65 characters: not a NAME.KEY, but stdin carries it


def test_every_value_of_the_file_is_redacted(box, canary):
    b = box(entry={"public_keys": ["SITE"]}, top=push())
    b.file.write_text(
        f"TOKEN={canary}\n"
        "OLD=old-value-one\nOLD=new-value-two\n"
        'PEM="-----BEGIN KEY-----\nline-one-abcdefgh\nline-two-ijklmnop\n-----END KEY-----"\n'
        'NL="first-part\\nsecond-part"\n'
        f"{LONG_KEY}=long-key-value\n"
        "SITE=https://app.example.test\n"
    )
    res = ran(b, "stdin-echo")
    for value in (canary, "old-value-one", "new-value-two", "line-one-abcdefgh",
                  "line-two-ijklmnop", "first-part\\nsecond-part", "long-key-value"):  # fmt: skip
        assert not b.shown(value), value
    assert "SITE=https://app.example.test" in res["stdout"]  # public: readable


def test_a_line_of_an_overridden_multi_line_value_is_redacted(box):
    # stdin carries every assignment, an overridden one too: a program printing one line
    # of the old value must not show it (branch review round 2)
    b = box(top=push())
    b.file.write_text(
        'PEM="-----BEGIN KEY-----\nold-line-abcdefgh\n-----END KEY-----"\nPEM=new-value-1\n'
    )
    res = ran(b, "stdin-line", "2")
    assert res["exit_code"] == 0, res
    assert not b.shown("old-line-abcdefgh")


def test_env_mode_registers_the_keys_it_did_not_hand_over(box):
    # the program can read the file itself: every value is registered, whatever keys says
    b = box(top=push({"file": "app", "via": "env", "keys": ["TOKEN"]}))
    res = ran(b, "cat", str(b.file))
    assert res["stdout"] == "TOKEN=[REDACTED]\nOTHER=[REDACTED]\n"


def test_a_file_value_straddling_the_output_cap_leaves_no_prefix(box, canary):
    top = {**push({"file": "app", "via": "env", "keys": ["TOKEN"]}),
           "limits": {"command_output_bytes": 1000}}  # fmt: skip
    b = box(top=top)
    half = len(canary) // 2
    ran(b, "straddle", "stdout", str(1000 - half), "ascii", "0")
    seen = b.runtime.prompts_text()
    assert not [canary[i : i + 8] for i in range(len(canary) - 7) if canary[i : i + 8] in seen]


# --------------------------------------------------- S4, S5, S8: order, confirm, terminal


def test_a_call_refused_by_its_arguments_reads_and_asks_nothing(box, canary):
    b = box(entry={"confirm": True}, top=push(deny_args=["^--bad"]))
    b.file.write_text(f"TOKEN={canary}\nGREETING=hi-$USER\n")  # stdin refuses it, once read
    b.run([call("--bad"), act("finish", summary="x")])
    assert b.trace.tool_errors == ["arg_not_allowed"]
    assert b.confirms == []


def test_a_missing_program_asks_nothing(box, tmp_path):
    top = push()
    top["commands"]["push"]["path"] = str(tmp_path / "no-such-program")
    b = box(entry={"confirm": True}, top=top)
    b.run([call("exit"), act("finish", summary="x")])
    assert b.trace.tool_errors == ["command_missing"]
    assert b.confirms == []


@posix
def test_a_file_linked_to_another_entrys_mid_task_is_not_handed_over(box, tmp_path, canary):
    # the link appears after task start, where the names were read, and before the run
    other = tmp_path / "other"
    other.mkdir()
    (other / ".env").write_text(f"OTHER_TOKEN={canary}\n")
    app = tmp_path / "app" / ".env"
    top = {"envfiles": {"app": {"path": str(app)}, "other": {"path": str(other / ".env")}},
           **push(prefix=("cat", "{env_file}"))}  # fmt: skip
    b = box(top=top)

    def link_then_run(_messages):
        app.unlink()
        app.symlink_to(other / ".env")
        return call()

    b.run([link_then_run, act("finish", summary="x", return_last_result=True)])
    assert b.trace.tool_errors == ["env_file_overlap"]
    b.assert_no_leak()


def test_a_confirmed_entry_asks_once_for_http_use_and_a_command(box):
    b = box(entry={"confirm": True}, top=push())
    result = b.run(
        [
            http("GET", f"{b.api.base}/api/user", auth="app.TOKEN"),
            call("exit"),
            act("finish", summary="ok"),
        ]
    )
    assert result["status"] == "ok", result
    assert [c[0] for c in b.confirms] == ["app"]


def test_a_denied_entry_starts_nothing(box, tmp_path):
    mark = tmp_path / "started"
    b = box(entry={"confirm": True}, top=push())
    b.confirm_answer = False
    result = b.run([call("mark", str(mark), "exit"), act("finish", summary="x")])
    assert result["status"] == "needs_user"
    assert not mark.exists()


@posix
@pytest.mark.parametrize("via", ["none", "stdin"])
def test_a_command_leads_its_own_session_with_no_terminal(box, via):
    top = push() if via == "stdin" else {"commands": {"push": plain()}}
    b = box(top=top)
    res = ran(b, "session")
    size = len(b.file.read_bytes()) if via == "stdin" else 0
    assert res["stdout"] == f"leader: True\ntty: refused\nstdin_bytes: {size}\n"


# ------------------------------------------------------------------ S12, S13: accounting


def test_the_command_is_offered_only_with_its_whole_entry(box):
    b = box(top=push())
    for secrets, offered in ((None, ["push"]), (["app"], ["push"]), (["app.TOKEN"], [])):
        b.run([act("finish", summary="x")], secrets=secrets)
        assert b.enum("run_command", "command") == offered, secrets
    b.file.write_text("not an assignment\n")
    b.run([act("finish", summary="x")])
    assert b.enum("run_command", "command") == []  # unreadable at task start


def test_a_task_naming_the_entry_is_offered_its_command(box):
    # naming only an entry offers the envfile tool alone, unless a command takes that file
    # (branch review round 2: "set app's secrets on staging" could not run its command)
    def tools(b) -> set[str]:
        actions = {x["properties"]["action"]["const"] for x in b.runtime.client.schemas[0]["anyOf"]}
        return actions - {"finish", "refuse", "ask_user"}

    b = box(top=push())
    b.run([act("finish", summary="x")], task="Set the app secrets on staging.")
    assert tools(b) == {"envfile", "run_command"}  # those two only: a small model offered
    assert b.enum("run_command", "command") == ["push"]  # every tool picked fill_form
    b = box(top={"commands": {"push": plain()}})
    b.run([act("finish", summary="x")], task="Set the app secrets on staging.")
    assert tools(b) == {"envfile"}  # no command takes it: envfile alone, as in part 1


def test_the_broker_refuses_an_entry_the_task_may_not_use_whole(tmp_path):
    file = tmp_path / ".env"
    file.write_text("TOKEN=abcdefgh\n")
    config = parse({"envfiles": {"app": {"path": str(file)}}})
    broker = SecretBroker(config, {}, set(), Scrubber(), entries=set(), record=Uses(None, "agent"))
    with pytest.raises(PolicyError) as refused:
        broker.env_file("app", "run_command", "push")
    assert refused.value.code == "unknown_secret"
    broker = SecretBroker(
        config, {}, set(), Scrubber(), entries={"app"}, record=Uses(None, "agent")
    )
    assert broker.env_file("app", "run_command", "push").keys() == ["TOKEN"]
    assert broker.uses == ["app"]


def test_a_run_that_exits_0_uses_the_entry(box):
    result = box(top=push()).run([call("exit"), act("finish", summary="ok")], secrets=["app"])
    assert result["status"] == "ok", result


def test_a_run_that_exits_0_uses_the_key_the_task_names(box, canary):
    # no secrets list: the task names app.STRIPE_KEY, and the program was handed it
    b = box(top=push())
    b.file.write_text(f"STRIPE_KEY={canary}\n")
    result = b.run([call("exit"), act("finish", summary="ok")], task="Push app.STRIPE_KEY.")
    assert result["status"] == "ok", result


def test_a_failed_run_does_not_use_the_entry(box):
    top = push()
    top["commands"]["plain"] = plain()
    b = box(top=top)
    result = b.run(
        [call("fail"), call("exit", command="plain"), act("finish", summary="ok")],
        secrets=["app"],
    )
    assert result["data"]["error"] == "secrets_unused", result
    assert result["data"]["secrets_unused"] == ["app"]
