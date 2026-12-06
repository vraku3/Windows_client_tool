"""core.offload.run_off_ui: the call runs off the UI thread, the answer
comes back on it, and a deleted guard widget gets nothing."""
import threading
import time

from PyQt6.QtWidgets import QApplication, QLabel

from core.offload import run_off_ui


def _wait_until(cond, timeout_s=5.0):
    deadline = time.monotonic() + timeout_s
    while not cond():
        assert time.monotonic() < deadline, "timed out"
        QApplication.processEvents()
        time.sleep(0.01)


def test_runs_off_the_ui_thread_and_answers_on_it(qapp):
    main = threading.get_ident()
    ran_on, answered_on, got = [], [], []

    def fn():
        ran_on.append(threading.get_ident())
        return 42

    def on_result(v):
        answered_on.append(threading.get_ident())
        got.append(v)

    run_off_ui(fn, on_result)
    _wait_until(lambda: got)
    assert got == [42]
    assert ran_on[0] != main
    assert answered_on[0] == main


def test_an_exception_reaches_on_error(qapp):
    errors = []

    def fn():
        raise OSError("pnputil said no")

    run_off_ui(fn, lambda v: None, errors.append)
    _wait_until(lambda: errors)
    assert "pnputil said no" in errors[0]


def test_a_deleted_guard_gets_nothing(qapp):
    from PyQt6 import sip
    label = QLabel()
    gate = threading.Event()
    got = []

    w = run_off_ui(lambda: gate.wait(5) or 1, got.append, got.append, guard=label)
    sip.delete(label)
    gate.set()
    _wait_until(lambda: w.finished_emitted)
    for _ in range(20):
        QApplication.processEvents()
        time.sleep(0.01)
    assert got == []
