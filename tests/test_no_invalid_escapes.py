"""No source file has an invalid escape sequence.

Python 3.12 turned "\\d" in a non-raw string from a silent DeprecationWarning
into a SyntaxWarning printed at every import, and a later version makes it an
error. A regex or a Windows path written without r"" is how they appear.
Compiled here with the warning raised as an error, so the file and line are
named rather than scrolling past in a log.
"""
import pathlib
import warnings

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_no_invalid_escape_sequences():
    problems = []
    for folder in ("src", "tests", "tools"):
        for path in sorted((ROOT / folder).rglob("*.py")):
            with warnings.catch_warnings():
                warnings.simplefilter("error", SyntaxWarning)
                warnings.simplefilter("error", DeprecationWarning)
                try:
                    compile(path.read_text(encoding="utf-8"), str(path), "exec")
                except SyntaxError as exc:
                    problems.append(f"{path.relative_to(ROOT)}:{exc.lineno}: {exc.msg}")
    assert problems == [], "\n".join(problems)
