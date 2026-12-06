"""Release notes for a tag, written from the commit subjects since the tag before it.

release.yml runs this to fill the GitHub Release body, which the About pane
shows under "What's new". Conventional-commit prefixes (``feat:``, ``fix(x):``)
decide the section; a subject without one goes under "Other changes".

    python tools/release_notes.py v1.0.1 [--previous v1.0.0] [--out notes.md]

With no --previous, the newest tag reachable from the tag's parent is used;
with none at all (the first release) every commit is listed.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

#: (heading, prefixes), in the order the notes show them.
SECTIONS = [
    ("New", ("feat",)),
    ("Fixes", ("fix",)),
    ("Faster", ("perf",)),
    ("Maintenance", ("refactor", "test", "tests", "ci", "build", "docs", "chore", "style")),
]
OTHER = "Other changes"
#: A release built from hundreds of commits is not read past this.
MAX_PER_SECTION = 60

_PREFIX = re.compile(r"^(?P<type>[a-zA-Z]+)(?:\((?P<scope>[^)]*)\))?!?:\s*(?P<text>.+)$")


def classify(subject: str) -> tuple[str, str]:
    """(section heading, line text) for one commit subject."""
    m = _PREFIX.match(subject.strip())
    if not m:
        return OTHER, subject.strip()
    kind = m.group("type").lower()
    text = m.group("text").strip()
    if m.group("scope"):
        text = f"**{m.group('scope').strip()}**: {text}"
    for heading, prefixes in SECTIONS:
        if kind in prefixes:
            return heading, text
    return OTHER, subject.strip()


def render(tag: str, previous: str | None, commits: list[tuple[str, str]]) -> str:
    """Markdown for (short hash, subject) pairs, newest first as git lists them."""
    grouped: dict[str, list[str]] = {}
    for short, subject in commits:
        if not subject.strip():
            continue
        heading, text = classify(subject)
        grouped.setdefault(heading, []).append(f"- {text} ({short})")
    since = f"since {previous}" if previous else "in this first release"
    lines = [f"Changes {since}: {len(commits)} commit(s)."]
    if not commits:
        lines = [f"No changes {since}."]
    for heading in [h for h, _ in SECTIONS] + [OTHER]:
        items = grouped.get(heading)
        if not items:
            continue
        lines += ["", f"### {heading}", ""]
        lines += items[:MAX_PER_SECTION]
        if len(items) > MAX_PER_SECTION:
            lines.append(f"- … and {len(items) - MAX_PER_SECTION} more")
    return "\n".join(lines) + "\n"


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True,
                          text=True, encoding="utf-8").stdout


def previous_tag(tag: str) -> str | None:
    try:
        return _git("describe", "--tags", "--abbrev=0", f"{tag}^").strip() or None
    except subprocess.CalledProcessError:
        return None                      # no earlier tag: the first release


def commits_between(previous: str | None, tag: str) -> list[tuple[str, str]]:
    rng = f"{previous}..{tag}" if previous else tag
    out = _git("log", "--no-merges", "--format=%h%x1f%s", rng)
    return [tuple(line.split("\x1f", 1)) for line in out.splitlines() if "\x1f" in line]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tag")
    ap.add_argument("--previous")
    ap.add_argument("--out")
    args = ap.parse_args()
    previous = args.previous or previous_tag(args.tag)
    text = render(args.tag, previous, commits_between(previous, args.tag))
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
