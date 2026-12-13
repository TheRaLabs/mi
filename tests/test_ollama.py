import json
import os
import stat
import sys

import pytest

from fakes import HERE
from mi_bot.runtime.ollama import OllamaRefused, OllamaServer, check_model_name, check_server_json


@pytest.fixture
def fake_ollama(tmp_path, monkeypatch):
    if os.name == "nt":
        path = tmp_path / "ollama.cmd"
        path.write_text(f'@"{sys.executable}" "{HERE / "fake_runtime.py"}" %*\r\n')
    else:
        path = tmp_path / "ollama"
        path.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{HERE / "fake_runtime.py"}" "$@"\n')
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    models = tmp_path / "models"
    models.mkdir()
    monkeypatch.setenv("OLLAMA_MODELS", str(models))
    monkeypatch.setenv("OLLAMA_HOST", "0.0.0.0:11434")  # must be overridden, never inherited
    home = tmp_path / "home"
    (home / ".ollama").mkdir(parents=True)
    return str(path), models, home


@pytest.mark.parametrize(
    "name", ["gpt-oss:120b-cloud", "qwen3:cloud", "cloud", "deepseek-v4-cloud:latest"]
)
def test_cloud_model_names_refused(name):
    with pytest.raises(OllamaRefused):
        check_model_name(name)


@pytest.mark.parametrize("name", ["qwen3.5:2b", "gemma4:e2b", "cloudberry-7b:q4"])
def test_local_model_names_allowed(name):
    check_model_name(name)


def test_server_json_cloud_enabled_refused(tmp_path):
    (tmp_path / ".ollama").mkdir()
    cfg = tmp_path / ".ollama" / "server.json"
    cfg.write_text(json.dumps({"disable_ollama_cloud": False}))
    with pytest.raises(OllamaRefused, match="disable_ollama_cloud"):
        check_server_json(tmp_path)
    cfg.write_text(json.dumps({"disable_ollama_cloud": True}))
    check_server_json(tmp_path)
    cfg.write_text("{not json")
    with pytest.raises(OllamaRefused):
        check_server_json(tmp_path)


def test_private_daemon_has_cloud_disabled_and_loopback(fake_ollama):
    binary, models, home = fake_ollama
    server = OllamaServer("qwen3.5:2b", binary=binary, idle_seconds=0, home=home)
    try:
        with server.session() as client:
            result = client.chat([{"role": "user", "content": "hi"}], {"type": "object"})
            assert json.loads(result.content)["action"] == "finish"
            assert client.count_tokens([{"role": "user", "content": "hi"}]) is None  # estimate only
        record = json.loads((models / "record.json").read_text())
        assert record["argv"] == ["serve"]
        assert record["env"]["OLLAMA_NO_CLOUD"] == "1"
        host = record["env"]["OLLAMA_HOST"]
        assert host.startswith("127.0.0.1:") and host != "127.0.0.1:11434"
        fixed, per_message = server.framing
        assert fixed >= 64 and per_message > 0  # calibrated from the fake's template overhead
    finally:
        server.stop()


def test_remote_model_metadata_refused(fake_ollama):
    binary, models, home = fake_ollama
    (models / "fake.json").write_text(json.dumps({"remote": True}))
    server = OllamaServer("qwen3.5:2b", binary=binary, idle_seconds=0, home=home)
    with pytest.raises(OllamaRefused, match="remote"):
        server.client()
    assert not server.running


def test_refuses_before_starting_when_server_json_enables_cloud(fake_ollama):
    binary, models, home = fake_ollama
    (home / ".ollama" / "server.json").write_text(json.dumps({"disable_ollama_cloud": False}))
    server = OllamaServer("qwen3.5:2b", binary=binary, idle_seconds=0, home=home)
    with pytest.raises(OllamaRefused):
        server.client()
    assert not (models / "record.json").exists()  # the daemon was never started
