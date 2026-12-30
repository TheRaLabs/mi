"""Whatever breaks while a refresh token is used, and whichever mi goes next (src/mi_bot/signins.py): the
note and the keychain alone decide. mi is killed at each step, or the step fails, and then two more mi
have their turn, at a server that ends the sign-in when a refresh token comes twice."""

# ruff: noqa: F811 - pytest's fixtures are imported, and named again where they are used
import json
import os
import shutil
from urllib.parse import parse_qs

import pytest
from test_exchange import ask
from test_refresh import SignIn, api, auth, cert, keys, mi  # noqa: F401 - fixtures

from mi_bot import keyring, net, signins
from mi_bot.secrets.base import StoreLocked

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl CLI")

REF = "keychain://mi/tok"


class Died(BaseException):
    """mi was killed here: what it had in memory is gone, and the OS frees its lock."""


class Steady(SignIn):
    """A server that never gives a new refresh token, as Google."""

    def __call__(self, request):
        assert parse_qs(request.body)["refresh_token"] == [self.live]
        self.count += 1
        return 200, {}, {"access_token": f"ya29.access-token-{self.count:04}", "expires_in": 3600}


# ------------------------------------------------------------------------- the ways to break


def step(owner, name, how, *, on=None, since=None, after=False):
    """The `on`th call of this function ends so, or each one `since` that, before it did anything or
    `after` it."""

    def breaking(m, kept, _auth):
        target = kept if owner == "keychain" else owner
        real, calls = getattr(target, name), []

        def broken(*args, **kw):
            calls.append(1)
            hit = len(calls) == on if on else len(calls) >= (since or 1)
            if hit and not after:
                raise how
            result = real(*args, **kw)
            if hit:
                raise how
            return result

        m.setattr(target, name, broken)

    return breaking


def altered(*, on=None):
    """The keychain takes the value and cuts it."""

    def breaking(m, _kept, _auth):
        real, calls = keyring.put, []

        def put(store, service, account, value, **kw):
            calls.append(1)
            real(store, service, account, value[:-3] if on in (None, len(calls)) else value, **kw)

        m.setattr(keyring, "put", put)

    return breaking


def answered(change, *, does_it=True):
    """The first request ends in this. The server has done its part by then, or hasn't."""

    def breaking(m, _kept, auth):
        server, before = auth.page, len(auth.seen)

        def page(request):
            first = len(auth.seen) == before + 1
            answer = server(request) if does_it or not first else None
            return change(answer) if first else answer

        m.setattr(auth, "page", page)

    return breaking


def both(*steps):
    return lambda *args: [one(*args) for one in steps]


def half(answer):
    return 200, {}, json.dumps(answer[2]).encode()[:-9]


FULL, LOCKED = OSError(28, "No space left on device"), StoreLocked("the keychain is locked")
DEAD, REFUSED = Died(), ConnectionRefusedError()
NOTE, PUT, READ = (signins, "write"), (keyring, "put"), ("keychain", "fetch")
DISK = (signins, "_to_disk")
CONNECT, ANSWER = (net._PinnedHTTPS, "connect"), (net, "exchange")

OK, FAILED, DIED = "ok", "failed", "died"
AGAIN = "sign in again"  # mi says so by itself, and sends nothing
TWICE = "used twice"  # the server says so, and has ended the sign-in

# In the order in which they come: what breaks, how this call ends and how the next mi's does, where the server gave
# a new refresh token before, and how the next one's does where this is the first. Then both for a server that never
# gives one. The first note says SENT, the second what came of it. The third look at the keychain checks what is there.
STEPS = {
    "the note can't be written":         (step(*NOTE, FULL, on=1), FAILED, OK, OK, FAILED, OK),
    "the note doesn't reach the disk":   (step(*DISK, FULL, on=1), FAILED, OK, OK, FAILED, OK),
    "killed before the note":            (step(*NOTE, DEAD, on=1), DIED, OK, OK, DIED, OK),
    "killed after the note":             (step(*NOTE, DEAD, on=1, after=True), DIED, AGAIN, OK, DIED, OK),
    "no connection":                     (step(*CONNECT, REFUSED, on=1), FAILED, OK, OK, FAILED, OK),
    "the server is busy":                (answered(lambda _: (500, {}, {}), does_it=False), FAILED, OK, OK, FAILED, OK),
    "the answer is lost":                (answered(lambda _: None), FAILED, AGAIN, TWICE, FAILED, OK),
    "half of the answer is lost":        (answered(half), FAILED, AGAIN, TWICE, FAILED, OK),
    "killed with the answer":            (step(*ANSWER, DEAD, on=1, after=True), DIED, AGAIN, TWICE, DIED, OK),
    "a new one that isn't a text":       (answered(lambda a: (200, {}, a[2] | {"refresh_token": [5]})), AGAIN, AGAIN, AGAIN, AGAIN, AGAIN),
    "killed before it is stored":        (step(*PUT, DEAD, on=1), DIED, AGAIN, TWICE, OK, OK),
    "not stored at once":                (step(*PUT, LOCKED, on=1), OK, OK, OK, OK, OK),
    "never stored":                      (step(*PUT, LOCKED), AGAIN, AGAIN, AGAIN, OK, OK),
    "never stored, and never noted":     (both(step(*PUT, LOCKED), step(*NOTE, FULL, since=2)), AGAIN, AGAIN, AGAIN, OK, OK),
    "killed after it is stored":         (step(*PUT, DEAD, on=1, after=True), DIED, OK, OK, OK, OK),
    "not read back at once":             (step(*READ, LOCKED, on=3), OK, OK, OK, OK, OK),
    "never read back":                   (step(*READ, LOCKED, since=3), AGAIN, OK, OK, OK, OK),
    "changed by the keychain once":      (altered(on=1), OK, OK, OK, OK, OK),
    "changed by the keychain":           (altered(), AGAIN, AGAIN, AGAIN, OK, OK),
    "killed after it is read back":      (step(*READ, DEAD, on=3, after=True), DIED, OK, OK, OK, OK),
    "the outcome can't be noted":        (step(*NOTE, FULL, on=2), OK, OK, OK, OK, OK),
    "killed before the outcome is noted": (step(*NOTE, DEAD, on=2), DIED, OK, OK, DIED, OK),
    "killed after the outcome is noted": (step(*NOTE, DEAD, on=2, after=True), DIED, OK, OK, DIED, OK),
}  # fmt: skip


@pytest.mark.parametrize("server", ["gave one before", "gives its first", "never gives one"])
@pytest.mark.parametrize("name", STEPS)
def test_whatever_breaks_no_refresh_token_is_used_twice(
    mi,
    auth,
    api,
    keys,
    name,
    server,
    monkeypatch,
):
    """But for one weak spot: the first time that a server gives a new one, if that very answer is lost."""

    def ends(svc):
        try:
            result = ask(svc, url=f"{api.base}/me")
        except Died:
            return DIED
        errors = {"exchange_not_saved": AGAIN, "exchange_failed": FAILED, "exchange_refused": TWICE}
        return OK if result["status"] == "ok" else errors[result["data"]["error"]]

    breaking, this, before, first, *steady = STEPS[name]
    after = before if server == "gave one before" else first
    if server == "never gives one":
        auth.page, (this, after) = Steady(), steady
    service = auth.page
    if server == "gave one before":
        assert ends(mi()) == OK
    with monkeypatch.context() as m:
        breaking(m, keys, auth)
        assert ends(mi()) == this
    sent = len(auth.seen)
    assert [ends(mi()), ends(mi())] == [after, after]
    assert service.ended == (after == TWICE) and (len(auth.seen) == sent) == (after == AGAIN)

    # and whatever it was, signing in again helps
    keys.values["tok"], auth.page = "1//signed-in-again-0001", SignIn("1//signed-in-again-0001")
    signins.start(REF, keys.values["tok"])
    assert ends(mi()) == OK


@pytest.mark.skipif(os.name == "nt", reason="a folder can't be opened there")
def test_the_note_is_on_the_disk_before_the_refresh_token_leaves(mi, auth, api, keys, monkeypatch):
    """A power cut would bring the note from before back, and then the refresh token goes twice."""
    did, real, replace = [], signins._to_disk, os.replace

    def to_disk(fd):
        real(fd)
        did.append(("on the disk", os.fstat(fd).st_ino))

    def replaced(*args):
        replace(*args)
        did.append("replaced")

    def page(request):
        did.append("sent")
        return service(request)

    service, auth.page = auth.page, page
    monkeypatch.setattr(signins, "_to_disk", to_disk)
    monkeypatch.setattr(signins.os, "replace", replaced)
    seen = []
    write = signins.write

    def written(ref, note):
        write(ref, note)
        seen.append(signins._file(ref).stat().st_ino)

    monkeypatch.setattr(signins, "write", written)
    assert ask(mi(), url=f"{api.base}/me")["status"] == "ok"
    folder = signins._file(REF).parent.stat().st_ino
    each = [[("on the disk", file), "replaced", ("on the disk", folder)] for file in seen]
    assert did == [*each[0], "sent", *each[1]]


def test_two_kills_in_a_row_are_no_second_weak_spot(mi, auth, api, keys, monkeypatch):
    """The first leaves a value that the note doesn't know. The server is the one it knows all the same."""
    ask(mi(), url=f"{api.base}/me")
    for name in ("killed after it is stored", "killed with the answer"):
        with monkeypatch.context() as m, pytest.raises(Died):
            STEPS[name][0](m, keys, auth)
            ask(mi(), url=f"{api.base}/me")
    assert ask(mi(), url=f"{api.base}/me")["data"] == {"error": "exchange_not_saved"}
    assert not auth.page.ended


def test_the_weak_spot_is_that_and_no_more():
    """A change that adds to it has to change this too."""
    weak = [name for name, (*_, first, _this, _next) in STEPS.items() if first == TWICE]
    assert weak == ["the answer is lost", "half of the answer is lost", "killed with the answer",
                    "killed before it is stored"]  # fmt: skip
    assert not any(TWICE in (before, after) for _, _, before, _, _, after in STEPS.values())
