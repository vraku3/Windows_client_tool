"""Constants and small helpers shared by the Log Viewer widget files."""
import logging

from PyQt6.QtCore import (QDate, QDateTime, QTime)


from modules.log_viewer.log_model import (  # noqa: I001
    COLUMNS, split_terms,
    COMPONENT, LogModel, MESSAGE, PACKAGE, SEVERITY, SOURCE, THREAD,
    TIME,
)

logger = logging.getLogger(__name__)

#: How often a followed file is checked. Fast enough to feel live, slow
#: enough that a busy log does not repaint the table continuously.
FOLLOW_MS = 1000

LEVELS = ("Error", "Warning", "Info")

#: How wide the Package column may get. Sized to content it took 470px on the
#: real archive -- servicing names run to 62 characters -- and stood empty on
#: every visible row while pushing Message off to the right. The full value is
#: in the message and the detail pane; the column only has to be enough to
#: recognise and compare.
PACKAGE_MAX_WIDTH = 240


def _size(count: int) -> str:
    """Bytes as something a person can read, for the status line.

    Local rather than imported: the only formatter in the tree lives inside
    the cleanup scanner's package, and reaching into that from here would tie
    two unrelated modules together for four lines.
    """
    step = float(count)
    for unit in ("B", "KB", "MB", "GB"):
        if step < 1024:
            return f"{step:.1f} {unit}"
        step /= 1024
    return f"{step:.1f} TB"



def _open_ended(box) -> None:
    """A range box with nothing entered read "2000-01-01 00:00:00", Qt's
    default, which looks like a real (and absurd) filter. Its minimum now
    stands for "no bound" and says so."""
    box.setMinimumDateTime(QDateTime(QDate(2000, 1, 1), QTime(0, 0)))
    box.setDateTime(box.minimumDateTime())
    box.setSpecialValueText("any time")
