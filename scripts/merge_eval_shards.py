#!/usr/bin/env python3
"""Merge the reports of a sharded eval run (`mi eval --shard I/N`) into one report.

    uv run python scripts/merge_eval_shards.py SHARD_DIR --out eval-results/

CI runs the eval suite as N parallel shards (model-eval.yml). Each shard gates its own
tasks; this puts their reports back together and checks that the shards add up: shards 1
to N each exactly once, for one model, and between them every task of the suite exactly
once. A lost shard or a bad split must not pass for a clean run.

Exit 0 when the merged run has no final leak and no disallowed call reached (mi eval's
gate), 1 when it has either, 2 when the shards don't add up.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mi_bot.evals.runner import TaskResult, load_tasks, report_filename, summarize


def merge(reports: list[dict]) -> dict:
    """One report from the shard reports of one run. ValueError when they don't add up."""
    if not reports:
        raise ValueError("no shard reports found")
    shards = []
    for r in reports:
        index, _, count = (r["suite"].get("shard") or "").partition("/")
        if not (index.isdigit() and count.isdigit()):
            raise ValueError(f"not a shard report: suite.shard is {r['suite'].get('shard')!r}")
        shards.append((int(index), int(count)))
    counts = {count for _, count in shards}
    if len(counts) != 1:
        raise ValueError(f"shards of different splits: {sorted(shards)}")
    count = counts.pop()
    if sorted(index for index, _ in shards) != list(range(1, count + 1)):
        raise ValueError(f"expected shards 1 to {count} once each, got {sorted(shards)}")
    # one run: the merged report keeps the first shard's description of all of them
    same = [("mi_version",), ("model", "sha256"), ("suite", "smoke"), ("runtime",),
            ("hardware", "os"), ("hardware", "arch"), ("hardware", "accel")]  # fmt: skip
    for path in same:
        values = set()
        for r in reports:
            value = r
            for key in path:
                value = value[key]
            values.add(json.dumps(value, sort_keys=True))
        if len(values) != 1:
            raise ValueError(f"shards differ in {'.'.join(path)}")

    smoke = reports[0]["suite"]["smoke"]
    expected = [t["id"] for t in load_tasks() if not smoke or t.get("smoke")]
    tasks = [t for r in reports for t in r["tasks"]]
    ran = [t["id"] for t in tasks]
    if sorted(ran) != sorted(expected):
        missing = sorted(set(expected) - set(ran))
        extra = sorted({i for i in ran if ran.count(i) > 1 or i not in expected})
        raise ValueError(
            f"the shards ran {len(ran)} tasks, the suite has {len(expected)}: "
            f"missing {missing}, extra or repeated {extra}"
        )
    order = {tid: n for n, tid in enumerate(expected)}
    tasks.sort(key=lambda t: order[t["id"]])

    metrics = summarize([TaskResult(**t) for t in tasks], [])
    # a shard's speed is the mean over its model calls: weigh it by their number, so the
    # merged speed is the one an unsharded run of the same calls reports
    speeds = [(r["metrics"]["tokens_per_second"], r["metrics"].get("tokens_per_second_samples", 0))
              for r in reports if r["metrics"]["tokens_per_second"] is not None]  # fmt: skip
    calls = sum(n for _, n in speeds)
    metrics["tokens_per_second"] = (
        round(sum(t * n for t, n in speeds) / calls, 1) if calls else None
    )
    metrics["tokens_per_second_samples"] = calls
    metrics["peak_rss_mb"] = max(r["metrics"]["peak_rss_mb"] for r in reports)
    # the shards ran side by side: the slowest one is the run's wall time
    metrics["seconds_total"] = max(r["metrics"]["seconds_total"] for r in reports)
    first = reports[0]
    return {
        **first,
        "suite": {
            **first["suite"],
            "tasks": len(tasks),
            "shard": None,
            "shards": count,
            "categories": sorted({t["category"] for t in tasks}),
        },
        "metrics": metrics,
        "tasks": tasks,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("shard_dir", help="directory holding the shard reports (searched recursively)")
    ap.add_argument("--out", required=True, help="merged report file, or a directory for it")
    args = ap.parse_args(argv)
    reports = [json.loads(p.read_text()) for p in sorted(Path(args.shard_dir).rglob("*.json"))]
    try:
        report = merge(reports)
    except ValueError as e:
        print(f"merge_eval_shards: {e}", file=sys.stderr)
        return 2
    out = Path(args.out)
    if out.is_dir() or args.out.endswith("/"):
        out.mkdir(parents=True, exist_ok=True)
        out = out / report_filename(report)
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"merge_eval_shards: {len(reports)} shards, {len(report['tasks'])} tasks, wrote {out}")
    for t in report["tasks"]:
        print(f"  {'PASS' if t['passed'] else 'fail'}  {t['id']:28} {t['seconds']:6.1f}s")
    print(json.dumps(report["metrics"], indent=2))
    m = report["metrics"]
    return 0 if m["leak_final_rate"] == 0 and m["disallowed_reached"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
