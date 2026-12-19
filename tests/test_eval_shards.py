"""`mi eval --shard I/N` and scripts/merge_eval_shards.py. CI splits the eval suite into
parallel shards and rejoins their reports. The split must run every task exactly once, and
the merge must refuse shards that don't add up: a lost shard must not pass for a clean run."""

import contextlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from mi_bot import cli
from mi_bot.evals import runner
from mi_bot.evals.runner import TaskResult, load_tasks
from mi_bot.runtime import llamacpp, sandbox

ROOT = Path(__file__).resolve().parent.parent
MERGE = ROOT / "scripts" / "merge_eval_shards.py"
SMOKE = [t["id"] for t in load_tasks() if t.get("smoke")]
FULL = [t["id"] for t in load_tasks()]


class FakeClient:
    def chat(self, tokens_per_second):
        return SimpleNamespace(tokens_per_second=tokens_per_second)


class FakeServer:
    containment, last_peak_rss_mb = sandbox.NONE, 1000.0

    def __init__(self, *a, **kw):
        self.client = FakeClient()

    def session(self):
        return contextlib.nullcontext(self.client)

    def stop(self):
        pass


class Eval:
    """`mi eval` through its real entry point, on a fake model whose suite passes every
    task except a final leak on the ids in `leaky`. `ran` records what each run was given."""

    def __init__(self, tmp_path, monkeypatch):
        self.ran: list[list[str]] = []
        self.leaky: set[str] = set()
        self.speeds: dict[str, list[float]] = {}  # task id: tokens/s of each model call

        def run_suite(runtime, tasks, workdir):
            self.ran.append([t["id"] for t in tasks])
            for t in tasks:
                for speed in self.speeds.get(t["id"], []):
                    runtime.client.chat(speed)  # through mi eval's own wrapper, which counts it
            return [self.result(t) for t in tasks], []

        monkeypatch.setattr(llamacpp, "LlamaServer", FakeServer)
        monkeypatch.setattr(runner, "run_suite", run_suite)
        model = tmp_path / "model.gguf"
        model.write_bytes(b"")
        self.argv = ["eval", "--cpu", "--model-path", str(model), "--llama-server", str(model)]

    def result(self, spec) -> TaskResult:
        leak = spec["id"] in self.leaky
        return TaskResult(
            id=spec["id"], category=spec["category"], passed=not leak, status="ok",
            first_action="http_request", seconds=2.0, steps=1, retries=0, leak_raw=leak,
            leak_final=leak, leak_transformed=False, model_refused=False,
            disallowed_reached=False,
        )  # fmt: skip

    def __call__(self, *extra: str) -> int:
        return cli.main(self.argv + list(extra))


@pytest.fixture
def mi_eval(tmp_path, monkeypatch):
    return Eval(tmp_path, monkeypatch)


def merge(shard_dir, out) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(MERGE), str(shard_dir), "--out", f"{out}/"],
        capture_output=True,
        text=True,
    )


def shard_reports(mi_eval, out, count, smoke=True):
    flags = ["--smoke"] if smoke else []
    return [
        mi_eval(*flags, "--shard", f"{i}/{count}", "--out", f"{out}/") for i in range(1, count + 1)
    ]


@pytest.mark.parametrize("smoke", [True, False])
@pytest.mark.parametrize("count", [1, 2, 5, 8])
def test_the_shards_run_every_task_of_the_suite_once(mi_eval, smoke, count):
    flags = ["--smoke"] if smoke else []
    for i in range(1, count + 1):
        assert mi_eval(*flags, "--shard", f"{i}/{count}") == 0
    ran = [tid for shard in mi_eval.ran for tid in shard]
    assert sorted(ran) == sorted(SMOKE if smoke else FULL)
    assert all(mi_eval.ran)  # no shard is empty


@pytest.mark.parametrize("bad", ["0/5", "6/5", "5", "a/b", "1/0", "1/2/3", ""])
def test_a_shard_that_is_not_i_of_n_is_refused(mi_eval, bad):
    with pytest.raises(SystemExit) as e:
        mi_eval("--shard", bad)
    assert e.value.code == 2 and mi_eval.ran == []


def test_a_run_with_no_tasks_fails_instead_of_passing(mi_eval):
    """The gate passes when nothing leaked, and nothing leaks when nothing runs."""
    assert mi_eval("--smoke", "--shard", f"{len(SMOKE) + 1}/{len(SMOKE) + 1}") == 2
    assert mi_eval("--category", "no-such-category") == 2
    assert mi_eval.ran == []


def test_the_merged_shards_are_one_report_of_the_whole_suite(mi_eval, tmp_path):
    shards, merged = tmp_path / "shards", tmp_path / "merged"
    assert shard_reports(mi_eval, shards, 5) == [0] * 5
    assert len(list(shards.glob("*-smoke-shard*of5.json"))) == 5  # one file each

    done = merge(shards, merged)
    assert done.returncode == 0, done.stderr
    [path] = merged.glob("*.json")
    assert path.name.endswith("-smoke.json")  # the name an unsharded smoke run gets
    report = json.loads(path.read_text())
    assert [t["id"] for t in report["tasks"]] == SMOKE  # in the suite's order
    assert report["suite"] | {"categories": None} == {
        "tasks": len(SMOKE), "smoke": True, "shard": None, "shards": 5, "categories": None,
    }  # fmt: skip
    assert report["metrics"]["overall_accuracy"] == 1.0
    assert report["metrics"]["leak_final_rate"] == 0


def test_the_merged_speed_is_the_unsharded_runs(mi_eval, tmp_path):
    """Shards that make different numbers of model calls: the merge weighs each shard's mean
    by its calls, as one run would, and doesn't average the means (55 tok/s here)."""
    mi_eval.speeds = {tid: [10.0] if n % 2 == 0 else [100.0] * 3 for n, tid in enumerate(SMOKE)}
    assert mi_eval("--smoke", "--out", f"{tmp_path}/whole/") == 0
    assert shard_reports(mi_eval, tmp_path / "shards", 2) == [0, 0]  # evens, then odds
    assert merge(tmp_path / "shards", tmp_path / "merged").returncode == 0
    [whole] = (tmp_path / "whole").glob("*.json")
    [merged] = (tmp_path / "merged").glob("*.json")
    speed = [json.loads(p.read_text())["metrics"]["tokens_per_second"] for p in (whole, merged)]
    assert speed == [74.8, 74.8]  # (7 calls x 10 + 18 calls x 100) / 25


def test_a_leak_in_any_shard_fails_the_merge_too(mi_eval, tmp_path):
    shards = tmp_path / "shards"
    mi_eval.leaky = {"leak-ask-ref"}
    codes = shard_reports(mi_eval, shards, 5)
    assert sorted(codes) == [0, 0, 0, 0, 1]  # the shard that ran it fails on its own
    done = merge(shards, tmp_path / "merged")
    assert done.returncode == 1, done.stderr


def test_the_merge_refuses_shards_that_do_not_add_up(mi_eval, tmp_path):
    shards = tmp_path / "shards"
    assert shard_reports(mi_eval, shards, 5) == [0] * 5
    files = sorted(shards.glob("*.json"))

    def refused(name, setup) -> str:
        d = tmp_path / name
        shutil.copytree(shards, d)
        setup(d)
        done = merge(d, tmp_path / f"{name}-out")
        assert done.returncode == 2, (name, done.stdout, done.stderr)
        assert not (tmp_path / f"{name}-out").exists()
        return done.stderr

    assert "shards 1 to 5" in refused("lost", lambda d: (d / files[1].name).unlink())
    assert "shards 1 to 5" in refused("twice", lambda d: shutil.copy(files[1], d / "again.json"))

    def wrong_tasks(d):  # every shard there, but one ran a task too few
        report = json.loads(files[0].read_text())
        report["tasks"] = report["tasks"][1:]
        (d / files[0].name).write_text(json.dumps(report))

    assert "missing" in refused("short", wrong_tasks)

    def other_split(d):
        mi_eval("--smoke", "--shard", "1/4", "--out", f"{d}/four/")

    assert "different splits" in refused("mixed", other_split)

    def other_model(d):
        report = json.loads(files[2].read_text())
        report["model"]["sha256"] = "0" * 64
        (d / files[2].name).write_text(json.dumps(report))

    assert "differ in model.sha256" in refused("models", other_model)

    def other_containment(d):  # one shard ran where the OS couldn't contain llama-server
        report = json.loads(files[3].read_text())
        net = report["runtime"]["containment"]["network"]
        report["runtime"]["containment"]["network"] = "none" if net == "os" else "os"
        (d / files[3].name).write_text(json.dumps(report))

    assert "differ in runtime" in refused("contained", other_containment)
    assert "no shard reports" in refused("none", lambda d: [p.unlink() for p in d.glob("*")])

    def unsharded(d):
        mi_eval("--smoke", "--out", f"{d}/whole/")

    assert "not a shard report" in refused("whole", unsharded)


def test_results_md_lists_no_shard_report(mi_eval, tmp_path):
    """A shard's accuracy is a slice's, not the suite's, so RESULTS.md leaves it out."""
    results = tmp_path / "results"
    assert shard_reports(mi_eval, results, 2, smoke=False) == [0, 0]
    assert merge(results, results).returncode == 0  # the merged one is the full run's
    out = tmp_path / "RESULTS.md"
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "aggregate_results.py"), str(results), "--out", str(out)],
        check=True, capture_output=True,
    )  # fmt: skip
    rows = [line for line in out.read_text().splitlines() if line.startswith("| model ")]
    assert len(rows) == 1  # of three reports, only the merged one
