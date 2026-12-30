"""A command on a server with a password, in every login shell it may have, and one with a real sudo
(docs/sdlc/ssh/spec.md). It needs Docker, which builds an image `mi-test-ssh` once, and a name for its container:

    MI_TEST_SSH_DOCKER=mi-test-ssh uv run pytest tests/test_ssh_docker.py

The server records each password it is given, so that a test can say that it got none. The container is
removed at the end, and the image stays: `docker rmi mi-test-ssh`."""

import json
import os
import subprocess
import time
from pathlib import Path

import pytest
from test_lines import SAY, WORDS

from fakes.servers import Keys, call, recorded, service, table
from fakes.sshd import keygen
from mi_bot.tools import ssh

NAME = os.environ.get("MI_TEST_SSH_DOCKER", "")
pytestmark = pytest.mark.skipif(not NAME, reason="MI_TEST_SSH_DOCKER isn't set")

ROOT = Path(__file__).resolve().parent.parent
PASSWORD = "made-up $1 `id` \\n 'q' \"d\" é"
SHELLS = ["bash", "dash", "zsh", "fish", "tcsh", "ksh", "mksh", "busybox"]
# sshd on 22 takes a password, on 23 one that it asks for its own way, with another host key
DOCKERFILE = f"""
FROM debian:trixie-slim
RUN apt-get update -q && apt-get install -qy --no-install-recommends openssh-server sudo python3 {" ".join(SHELLS)}
RUN printf '#!/bin/sh\\nexec busybox sh "$@"\\n' > /bin/busybox-sh && chmod 755 /bin/busybox-sh
RUN printf '#!/bin/sh\\ncat >> /var/log/given\\necho >> /var/log/given\\n' > /bin/given && chmod 755 /bin/given
RUN sed -i '1i auth optional pam_exec.so expose_authtok quiet /bin/given' /etc/pam.d/sshd
RUN mkdir -p /run/sshd && ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/other_key && touch /var/log/given
RUN printf 'UsePAM yes\\nPerSourcePenalties no\\nPrintMotd no\\nAllowTcpForwarding yes\\nBanner /etc/issue.net\\n' > /etc/ssh/both
RUN (cat /etc/ssh/both; echo 'Port 22\\nPasswordAuthentication yes\\nKbdInteractiveAuthentication no') > /etc/ssh/one
RUN (cat /etc/ssh/both; echo 'Port 23\\nHostKey /etc/ssh/other_key\\nPasswordAuthentication no\\nKbdInteractiveAuthentication yes') > /etc/ssh/two
RUN echo 'Defaults timestamp_type=global' > /etc/sudoers.d/test && echo 'u_free ALL=(root) NOPASSWD: /bin/cat' >> /etc/sudoers.d/test
RUN for s in {" ".join(SHELLS)}; do p=$(command -v $s); [ $s = busybox ] && p=/bin/busybox-sh; useradd -m -s $p u_$s; done; useradd -m u_free; usermod -aG sudo u_bash
CMD /usr/sbin/sshd -f /etc/ssh/two && exec /usr/sbin/sshd -D -f /etc/ssh/one
"""


def docker(*args: str, stdin: str = "") -> str:
    done = subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr[-3000:]
    return done.stdout


class Server:
    def __init__(self):
        docker("build", "-q", "-t", "mi-test-ssh", "-", stdin=DOCKERFILE)
        docker("run", "-d", "--name", NAME, "-p", "127.0.0.1::22", "-p", "127.0.0.1::23",
               "-v", f"{ROOT}:/src:ro", "mi-test-ssh")  # fmt: skip
        self.inside("chpasswd", stdin="".join(f"u_{s}:{PASSWORD}\n" for s in [*SHELLS, "free"]))
        self.ports = [int(docker("port", NAME, p).split(":")[1]) for p in ("22/tcp", "23/tcp")]
        self.host_keys = [self._host_key("ssh_host_ed25519_key"), self._host_key("other_key")]
        time.sleep(1)

    def _host_key(self, name: str) -> str:
        return " ".join(self.inside("cat", f"/etc/ssh/{name}.pub").split()[:2])

    def inside(self, *args: str, user: str = "root", stdin: str = "") -> str:
        return docker("exec", "-i", "-u", user, NAME, *args, stdin=stdin)

    def given(self) -> list[str]:
        """The passwords it got since the last time."""
        lines = self.inside("sh", "-c", "tr -d '\\000' < /var/log/given; : > /var/log/given")
        return lines.split("\n")[:-1]

    def nas(self, shell="bash", which=0, password=PASSWORD, host_key="", **rules):
        way = {"host": "127.0.0.1", "port": self.ports[which], "user": f"u_{shell}", "key": "",
               "host_key": host_key or self.host_keys[which], "password": "nas_password"}  # fmt: skip
        rules = rules or {"allow_lines": ["(?s).*"]}
        return service(table(way, **rules), Keys(nas_password=password))


@pytest.fixture(scope="module")
def server():
    found = None
    try:
        found = Server()
        yield found
    finally:
        subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)


@pytest.mark.parametrize("shell", SHELLS)
def test_what_an_agent_writes_never_becomes_syntax_in_any_login_shell(server, shell):
    svc = server.nas(shell)
    assert json.loads(call(svc, "python3", "-c", SAY, "in")["data"]["stdout"]) == ["in"]
    for start in range(0, len(WORDS), 20):
        words = WORDS[start : start + 20]
        result = call(svc, "python3", "-c", SAY, *words)
        assert result["status"] == "ok", result
        assert json.loads(result["data"]["stdout"]) == words
    assert server.inside("ls", f"/home/u_{shell}") == ""  # and no redirect made a file


@pytest.mark.parametrize("which", [0, 1])
def test_a_password_signs_in_whichever_way_the_server_asks(server, which):
    server.given()
    result = call(server.nas(which=which), "env")
    assert result["status"] == "ok" and ssh.PASSWORD not in result["data"]["stdout"]
    assert server.given() == [PASSWORD]  # what is recorded when one arrives


@pytest.mark.parametrize("which", [0, 1])
def test_a_wrong_password_is_tried_once(server, which):
    server.given()
    result = call(server.nas(which=which, password="made-up-wrong"), "id")
    assert result["status"] == "needs_user" and result["data"] == {"error": "login_refused"}
    assert server.given() == ["made-up-wrong"]


def test_a_server_with_another_host_key_is_given_no_password(server):
    server.given()
    for which in (0, 1):
        svc = server.nas(which=which, host_key=server.host_keys[1 - which])
        assert call(svc, "id")["data"] == {"error": "host_key_changed"}
    assert server.given() == []


def test_a_key_isnt_offered_to_a_server_that_wants_a_password(server, tmp_path):
    result = call(server.nas("zsh"), "sh", "-c", "echo $SSH_CLIENT; ls -a ~/.ssh 2>&1 | wc -l")
    assert result["status"] == "ok"
    assert [e["where"].split()[1].split(":")[0] for e in recorded()] == ["u_zsh@127.0.0.1"]


# ------------------------------------------------------- mi on the server's own side

# mi itself, in the container and as one of its users, with a dialog of the test's
INSIDE = """
import json, os, sys, tomllib
sys.path[:0] = ["/src/src", "/src/tests"]
os.environ["MI_HOME"] = "/tmp/mi-home-%d" % os.getuid()
from fakes.servers import Keys, call, service
from mi_bot import presets
given = json.loads(sys.stdin.read())
data, shown = given.get("config", {}), []
if "sudo" in given:
    name, block = presets.sudo_block(*given["sudo"])
    data = tomllib.loads(block)
    data["commands"][name] |= given.get("more", {})
    command = name
else:
    command = "nas"
def types(label, text, brief=""):
    shown.append(text)
    return given["password"]
svc = service(data, Keys(**given.get("keys", {})), prompt_command=types)
results = [call(svc, *words, command=command) for words in given["calls"]]
print(json.dumps({"results": results, "shown": shown}))
"""


def mi_inside(server, *calls, user="u_bash", **given):
    given = {"password": PASSWORD, "calls": calls, **given}
    out = server.inside("python3", "-c", INSIDE, user=user, stdin=json.dumps(given))
    return json.loads(out)


def test_sudo_runs_what_is_allowed_as_root_and_only_with_the_password(server):
    id_ = ["/usr/bin/id", ["-u", "-n"]]
    did = mi_inside(server, ["-u"], ["-n"], sudo=id_)
    ran, refused = did["results"]
    assert ran["status"] == "ok" and ran["data"]["stdout"] == "0\n" and ran["data"]["stderr"] == ""
    assert refused["data"]["exit_code"] == 1  # `id -n` alone is id's own error
    assert "'/usr/bin/id'" in did["shown"][0] and "'-u'" in did["shown"][0]
    wrong = mi_inside(server, ["-u"], sudo=id_, password="made-up-wrong")["results"][0]
    assert wrong["data"]["error"] == "exit_nonzero" and "0\n" not in wrong["data"]["stdout"]
    other = mi_inside(server, ["-g"], sudo=id_)
    assert other["results"][0]["data"]["error"] == "line_not_allowed" and other["shown"] == []


WAYS = """
mkdir -p /home/u_dash/apps/vendor/bin /opt/ours/bin /tmp/roots/bin
cp /usr/bin/id /home/u_dash/apps/vendor/bin/tool; cp /usr/bin/id /opt/ours/bin/tool; cp /usr/bin/id /tmp/roots/bin/tool
chown u_dash /home/u_dash/apps
ln -sfn /home/u_dash/apps/vendor /opt/ours/vendor
ln -sfn /opt/ours/bin /opt/ours/again
ln -sfn /opt/ours/bin /tmp/roots-link
install -o u_dash -m 555 /usr/bin/id /opt/ours/bin/owned
install -d -o u_dash -m 555 /opt/ours/closed; cp /usr/bin/id /opt/ours/closed/tool
install -d -g u_dash -m 775 /opt/ours/group; cp /usr/bin/id /opt/ours/group/tool
su u_dash -c "ln -sfn /opt/ours/bin /tmp/my-link; mkdir -p /tmp/mine"; cp /usr/bin/id /tmp/mine/tool
"""


@pytest.mark.parametrize("program, safe", [
    ("/usr/bin/id", True), ("/bin/id", True), ("/opt/ours/bin/tool", True), ("/opt/ours/again/tool", True),
    ("/tmp/roots/bin/tool", True),  # nobody else can rename what is root's in a folder with the sticky bit
    ("/tmp/roots-link/tool", True),
    ("/home/u_dash/apps/vendor/bin/tool", False),  # `vendor` can be renamed, and another put there
    ("/opt/ours/vendor/bin/tool", False),  # and a link leads through it
    ("/tmp/my-link/tool", False), ("/tmp/mine/tool", False),  # in the same folder, and the user's own
    ("/opt/ours/bin/owned", False), ("/opt/ours/closed/tool", False), ("/opt/ours/group/tool", False),
])  # fmt: skip
def test_sudo_takes_a_program_only_if_all_the_way_to_it_is_roots(server, program, safe):
    server.inside("sh", "-c", WAYS)
    script = """
import sys; sys.path.insert(0, "/src/src")
from mi_bot import presets
try: presets.sudo_block(sys.argv[1], ["x"]); print("taken")
except presets.PresetError as exc: print(exc)
"""
    said = server.inside("python3", "-c", script, program, user="u_dash")
    assert (said == "taken\n") is safe, said
    assert safe or "belongs to root" in said


def test_an_earlier_sudo_doesnt_count_and_this_one_doesnt_later(server):
    def cached() -> bool:
        return subprocess.run(["docker", "exec", "-u", "u_bash", NAME, "sudo", "-n", "true"], capture_output=True).returncode == 0  # fmt: skip

    server.inside("sudo", "-S", "-v", user="u_bash", stdin=PASSWORD + "\n")
    assert cached()  # as it is after somebody typed it in a terminal
    wrong = mi_inside(server, ["-u"], sudo=["/usr/bin/id", ["-u"]], password="made-up-wrong")
    assert wrong["results"][0]["data"]["error"] == "exit_nonzero"
    server.inside("sudo", "-K", user="u_bash")
    assert mi_inside(server, ["-u"], sudo=["/usr/bin/id", ["-u"]])["results"][0]["status"] == "ok"
    assert not cached()


def test_where_sudo_asks_for_no_password_the_program_gets_it(server):
    """Known, and the guide says not to use it there. What the program prints of it is still taken out."""
    did = mi_inside(server, [], user="u_free", sudo=["/bin/cat", [""]])
    assert (
        did["results"][0]["status"] == "ok" and did["results"][0]["data"]["stdout"] == "[REDACTED]"
    )


def test_a_program_of_roots_that_mi_cant_stop(server):
    did = mi_inside(
        server, ["30"], sudo=["/usr/bin/sleep", ["[0-9]+"]], more={"timeout_seconds": 5}
    )
    (result,) = did["results"]
    assert result["data"]["error"] == "timed_out" and result["data"].get("still_running") is True
    assert "couldn't stop it" in result["summary"]


def test_a_users_own_key_and_settings_are_never_used(server, tmp_path):
    """mi's key isn't on the server and the user's own is. ssh looks for that one in the home folder that the
    system has for the user, whatever HOME says, so only a real user can show it."""
    own, mine = keygen(tmp_path / "own"), keygen(tmp_path / "mine")
    server.inside("sh", "-c", "mkdir -p ~/.ssh; cat > ~/.ssh/id_ed25519; chmod 600 ~/.ssh/id_ed25519", user="u_bash", stdin=own.read_text())  # fmt: skip
    server.inside(
        "sh",
        "-c",
        "cat > ~/.ssh/authorized_keys",
        user="u_bash",
        stdin=Path(f"{own}.pub").read_text(),
    )
    server.inside("sh", "-c", "printf 'Match exec \"touch /tmp/ran-it\"\\n' > ~/.ssh/config", user="u_bash")  # fmt: skip
    way = {"host": "127.0.0.1", "user": "u_bash", "host_key": server.host_keys[0], "key": "nas_key"}
    data = {"secrets": {"nas_key": {"ref": "keychain://mi/nas_key"}},
            "commands": {"nas": {"allow_lines": [".*"], "ssh": way}}}  # fmt: skip
    # the user's own ssh would sign in with that key: this is what must not happen
    plain = "ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null 127.0.0.1 id -u"
    assert server.inside("sh", "-c", plain, user="u_bash").strip().isdigit()
    did = mi_inside(server, ["id"], config=data, keys={"nas_key": mine.read_text()})
    assert did["results"][0]["data"] == {"error": "login_refused"}
    did = mi_inside(server, ["echo", "in"], config=data, keys={"nas_key": own.read_text()})
    assert did["results"][0]["data"]["stdout"] == "in\n"
    assert server.inside("sh", "-c", "ls /tmp | grep -c ran-it || true").strip() == "0"
