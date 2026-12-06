"""Run one shard of the test suite, one pytest process per test file.

CI used to run nine hand-picked files out of ~700, so a refactor that broke
dozens of tests (the security_reader split, 2026-12-05) passed CI and was
caught only on the owner's PC. This runs EVERY tests/test_*.py, split into
N shards by a stable index so each shard is the same set on every run.

One process per file, not one for the shard: the conftest records native Qt
crashes that happen only in whole-suite runs (thousands of live widgets), and
an access violation in one file must not take the other 170 with it. Each
file gets a wall-clock limit as well as pytest-timeout's per-test one, so a
hung native call is reported as TIMED OUT instead of stalling the job.

    python tools/ci_run_shard.py --shard 1 --of 4 [--file-timeout 600] [--coverage DIR]

--coverage DIR runs each file under `coverage run --parallel-mode` (settings
from pyproject's [tool.coverage.*]) and leaves one data file per test file in
DIR, named cov.* (no leading dot: upload-artifact skips hidden files). CI's
coverage job combines every shard's files into one report. It is a report,
not a gate.

Exits 1 if any file failed, crashed or timed out; prints a summary either way.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# pytest exit codes: 0 passed, 5 no tests collected (a file whose tests are all
# skipped for want of elevation collects them, so 5 really is "nothing here").
_OK_CODES = {0, 5}


def shard_files(shard: int, of: int) -> list[Path]:
    files = sorted((ROOT / "tests").glob("test_*.py"), key=lambda p: p.name.lower())
    return [f for i, f in enumerate(files) if i % of == shard - 1]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shard", type=int, required=True)
    ap.add_argument("--of", type=int, required=True)
    ap.add_argument("--file-timeout", type=int, default=600)
    ap.add_argument("--test-timeout", type=int, default=180)
    ap.add_argument("--coverage", metavar="DIR")
    args = ap.parse_args()
    if not 1 <= args.shard <= args.of:
        ap.error("--shard must be between 1 and --of")

    files = shard_files(args.shard, args.of)
    print(f"Shard {args.shard}/{args.of}: {len(files)} test files", flush=True)
    env = dict(os.environ, QT_QPA_PLATFORM=os.environ.get("QT_QPA_PLATFORM", "offscreen"))
    runner = [sys.executable, "-m", "pytest"]
    if args.coverage:
        cov_dir = Path(args.coverage).resolve()
        cov_dir.mkdir(parents=True, exist_ok=True)
        env["COVERAGE_FILE"] = str(cov_dir / "cov")
        runner = [sys.executable, "-m", "coverage", "run", "--parallel-mode", "-m", "pytest"]
    problems: list[tuple[str, str]] = []
    started = time.monotonic()

    for n, f in enumerate(files, 1):
        rel = f.relative_to(ROOT).as_posix()
        cmd = [*runner, rel, "-q", "-rfE",
               f"--timeout={args.test_timeout}", "-p", "no:cacheprovider"]
        t0 = time.monotonic()
        try:
            proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True,
                                  text=True, encoding="utf-8", errors="replace",
                                  timeout=args.file_timeout)
            code, out = proc.returncode, proc.stdout + proc.stderr
            verdict = "ok" if code in _OK_CODES else (
                "FAILED" if code == 1 else f"CRASHED (exit {code})")
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or "") + (exc.stderr or "")
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            verdict = f"TIMED OUT after {args.file_timeout}s"
        took = time.monotonic() - t0
        print(f"[{n:3}/{len(files)}] {verdict:<24} {took:6.1f}s  {rel}", flush=True)
        if verdict != "ok":
            problems.append((rel, verdict))
            print(f"::group::{rel} output", flush=True)
            print(out[-12000:], flush=True)
            print("::endgroup::", flush=True)

    print(f"\nShard {args.shard}/{args.of} finished in {time.monotonic() - started:.0f}s: "
          f"{len(files) - len(problems)} ok, {len(problems)} not ok", flush=True)
    for rel, verdict in problems:
        print(f"  {verdict:<24} {rel}", flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(f"### Shard {args.shard}/{args.of}: {len(files) - len(problems)} ok, "
                     f"{len(problems)} not ok\n\n")
            for rel, verdict in problems:
                fh.write(f"- `{rel}`: {verdict}\n")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
