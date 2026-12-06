"""Profile one start of the app, from main() to N seconds after the window shows.

    python tools/startup_profile.py [--seconds 8] [--top 40] [--out FILE]

Runs `main.main()` under cProfile, quits the app itself after `--seconds`
(so nothing has to be clicked), and prints the functions with the largest
cumulative time, plus the app's own "Startup ..." line. Read-only: it starts
the app as a normal start would, nothing more. The app allows one copy per
session, so close any running copy first (an elevated copy blocks this one).
"""
from __future__ import annotations

import argparse
import cProfile
import io
import os
import pstats
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=8.0)
    ap.add_argument("--top", type=int, default=40)
    ap.add_argument("--out", default="")
    opts = ap.parse_args()
    sys.argv = [sys.argv[0]]                     # main() parses its own args

    from PyQt6.QtCore import QTimer
    from PyQt6.QtWidgets import QApplication

    def arm_quit() -> None:
        app = QApplication.instance()
        if app is None:                         # not built yet: try again shortly
            QTimer.singleShot(50, arm_quit)
            return
        QTimer.singleShot(int(opts.seconds * 1000), app.quit)

    import main as app_main
    original = app_main.MainWindow.show

    def show_and_arm(self, *a, **k):
        result = original(self, *a, **k)
        arm_quit()
        return result

    app_main.MainWindow.show = show_and_arm

    # main() ends in os._exit (skips interpreter teardown); turn that into a
    # SystemExit here so the profile can still be printed.
    def no_hard_exit(code=0):
        raise SystemExit(code)
    app_main.os._exit = no_hard_exit
    prof = cProfile.Profile()
    try:
        prof.runcall(app_main.main)
    except SystemExit as e:
        print(f"main() exited with {e.code}")
    buf = io.StringIO()
    stats = pstats.Stats(prof, stream=buf).sort_stats("cumulative")
    stats.print_stats(opts.top)
    text = buf.getvalue()
    print(text)
    if opts.out:
        with open(opts.out, "w", encoding="utf-8") as f:
            f.write(text)
    from core import startup_timing
    print(startup_timing.format_line(startup_timing.summary()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
