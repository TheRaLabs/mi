import pytest

from mi_bot.config import parse
from mi_bot.log import EventLog
from mi_bot.policy import PolicyError
from mi_bot.scrub import Scrubber
from mi_bot.secrets import ConfirmationDenied, StoreUnavailable
from mi_bot.secrets.broker import SecretBroker
from mi_bot.secrets.stores import MemoryStore
from mi_bot.uses import Uses


def make(canary, confirm=None, authorized=("gh", "pw"), secrets=None, log=None):
    cfg = parse(
        {
            "secrets": secrets
            or {
                "gh": {"ref": "memory://gh", "allow_urls": ["https://api.github.com/"]},
                "pw": {"ref": "memory://pw", "confirm": True},
            }
        }
    )
    store = MemoryStore({"gh": canary, "pw": canary + "-pw"})
    scrub = Scrubber(high_entropy="off")
    broker = SecretBroker(
        cfg, {"memory": store}, set(authorized), scrub, confirm, log, "0123456789ab",
        record=Uses(None, "agent"),
    )  # fmt: skip
    return broker, store, scrub


def test_just_in_time_and_cached(canary):
    broker, store, scrub = make(canary)
    assert store.fetches == []  # nothing fetched until a tool needs it
    assert broker.get("gh", "http_request", "api.github.com") == canary
    assert broker.get("gh", "http_request", "api.github.com") == canary
    assert store.fetches == ["gh"]
    assert scrub.find(f"x {canary} y") == {"gh"}


def test_unauthorized_secret_never_fetched(canary):
    broker, store, _ = make(canary, authorized=("pw",))
    with pytest.raises(PolicyError):
        broker.get("gh", "http_request", "api.github.com")
    assert store.fetches == []


@pytest.mark.parametrize("answer, exc", [(False, ConfirmationDenied), (None, ConfirmationDenied)])
def test_confirmation_denied_or_unavailable(canary, answer, exc, tmp_path):
    asked = []
    log = EventLog(tmp_path / "mi.log")

    def confirm(name, tool, dest):
        asked.append((name, tool, dest))
        return answer

    broker, store, _ = make(canary, confirm, log=log)
    with pytest.raises(exc) as e:
        broker.get("pw", "fill_form", "shop.example")
    assert e.value.needs_user
    assert asked == [("pw", "fill_form", "shop.example")]
    assert store.fetches == []  # denied before the store is touched
    assert canary not in (tmp_path / "mi.log").read_text()


def test_confirmation_asked_once_per_task(canary):
    count = []
    broker, _, _ = make(canary, lambda *a: count.append(a) or True)
    broker.get("pw", "fill_form", "shop.example")
    broker.get("pw", "fill_form", "shop.example")
    assert len(count) == 1


def test_confirm_all(canary):
    cfg_secrets = {"gh": {"ref": "memory://gh"}}
    broker, _, _ = make(canary, lambda *a: None, secrets=cfg_secrets, authorized=("gh",))
    broker.get("gh", "x", "y")  # confirm_all off: no prompt needed
    from dataclasses import replace

    broker.config = replace(
        broker.config, security=replace(broker.config.security, confirm_all=True)
    )
    broker._cache.clear()
    with pytest.raises(ConfirmationDenied):
        broker.get("gh", "x", "y")


def test_wipe_zeroes_and_disables(canary):
    broker, _, _ = make(canary)
    broker.get("gh", "http_request", "api.github.com")
    value = broker._cache["gh"]
    buf = value._buf
    broker.wipe()
    assert all(b == 0 for b in buf) and len(value) == 0
    with pytest.raises(RuntimeError):
        broker.get("gh", "http_request", "api.github.com")


def test_missing_store(canary):
    secrets = {"gh": {"ref": "op://a/b/c"}}
    broker, _, _ = make(canary, secrets=secrets, authorized=("gh",))
    with pytest.raises(StoreUnavailable):
        broker.get("gh", "x", "y")


def test_secret_value_repr_hides_value(canary):
    from mi_bot.secrets import SecretValue

    v = SecretValue(canary)
    assert canary not in repr(v) and canary not in str(v) and canary not in f"{v}"
