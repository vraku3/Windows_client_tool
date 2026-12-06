import os
import sys

# Add src/ to path so tests can import `core.*` directly
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
# ...and tests/ itself, for shared helpers such as `_sparse`. APPENDED, never
# first: tests/ has its own `modules` package, which would shadow src/modules.
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

import pytest
from PyQt6.QtWidgets import QApplication

# The app drops a PSModulePath inherited from PowerShell 7 at start-up (see
# core.system_paths.drop_foreign_psmodulepath); a pwsh-launched test run needs
# the same, or every Windows PowerShell child loses the Cert: drive.
from core.system_paths import drop_foreign_psmodulepath  # noqa: E402
drop_foreign_psmodulepath()


@pytest.fixture(scope="session", autouse=True)
def _isolated_operation_mutex(tmp_path_factory):
    import uuid
    from core import operation_lock
    original = operation_lock.MUTEX_NAME
    original_sidecar = operation_lock._sidecar
    operation_lock.MUTEX_NAME = "Local\\WinClientTool_pytest_" + uuid.uuid4().hex
    temp_dir = tmp_path_factory.mktemp("op_lock")
    operation_lock._sidecar = lambda: temp_dir / "operation_lock.json"
    yield
    operation_lock.MUTEX_NAME = original
    operation_lock._sidecar = original_sidecar


@pytest.fixture(scope="session", autouse=True)
def _isolated_test_histories(tmp_path_factory):
    from modules.debloat import debloat_history
    from modules.quick_fix import quick_fix_history
    temp_dir = tmp_path_factory.mktemp("test_histories")
    orig_debloat = debloat_history._history_path
    orig_qfix = quick_fix_history._history_path
    debloat_history._history_path = lambda: str(temp_dir / "debloat_history.json")
    quick_fix_history._history_path = lambda: str(temp_dir / "quick_fix_history.json")
    yield
    debloat_history._history_path = orig_debloat
    quick_fix_history._history_path = orig_qfix


@pytest.fixture(scope="session", autouse=True)
def qapp():
    app = QApplication.instance() or QApplication(sys.argv)
    yield app


@pytest.fixture(scope="module")
def fresh_widgets(qapp):
    """Delete windows earlier test modules left behind, before an app-wide restyle.

    `app.setStyleSheet` repolishes EVERY live widget. Thousands of half-torn-down
    widgets from earlier modules made the theme tests crash natively in whole-suite
    runs (access violation / 0xC0000409, 2 of 2 runs on 2026-10-22), never alone.
    Only `qapp` is session-scoped, so nothing later still needs these windows.
    Opt in per module (pytestmark); an autouse version broke other tests before.
    """
    import gc
    from PyQt6.QtCore import QCoreApplication, QEvent
    for widget in QApplication.topLevelWidgets():
        widget.close()
        widget.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
    qapp.processEvents()
    gc.collect()
    yield


@pytest.fixture(autouse=True)
def _cleanup_scan_cache_cleared():
    """Don't let one test's measurement answer another test's scan.

    The cleanup scan cache is keyed on the scanner's `__name__`, which is
    right in the app (a scanner name is unique and stable, and the catalog
    builds a fresh callable per tab so the function OBJECT is not) and
    wrong across tests, where two files can each define a local
    `scan_slow`. Guarded on the module already being imported, so the tests
    that never touch cleanup pay nothing.
    """
    module = sys.modules.get("modules.cleanup.cleanup_scanner.scan_cache")
    if module is not None:
        module.invalidate()
    yield
    module = sys.modules.get("modules.cleanup.cleanup_scanner.scan_cache")
    if module is not None:
        module.invalidate()


@pytest.fixture(autouse=True)
def _cleanup_deletion_log_isolated(tmp_path, monkeypatch):
    """delete_items() logs every path it removes to %APPDATA%; dozens of
    tests delete scratch files through it, and none of that belongs in the
    real machine's audit log."""
    from modules.cleanup import cleanup_history
    monkeypatch.setattr(cleanup_history, "_deleted_path",
                        lambda: str(tmp_path / "cleanup_deleted.json"))


@pytest.fixture(autouse=True)
def _catalog_readers_restored():
    """Put back any security-catalog reader a test swapped out.

    `catalog/<category>.py` holds its CONTROLS at module level, so every
    load_catalog() hands back the SAME SecurityControl objects. A test that
    does `object.__setattr__(control, "reader", ...)` -- which several must,
    to prove a tab reads only its own controls -- changes them for the rest
    of the session. That is how test_security_reader_defender.py started
    failing in a whole-suite run while passing on its own.

    Guarded on the module already being imported, so the ~2,400 tests that
    never touch the catalog pay nothing.
    """
    module = sys.modules.get("modules.security_dashboard.catalog")
    if module is None:
        yield
        return
    catalog = module.load_catalog()
    originals = {cid: control.reader for cid, control in catalog.items()}
    yield
    for control_id, reader in originals.items():
        control = catalog.get(control_id)
        if control is not None and control.reader is not reader:
            object.__setattr__(control, "reader", reader)


@pytest.fixture(autouse=True)
def _global_pool_has_no_instance_overrides():
    """Clear any instance-level start/tryStart left on Qt's GLOBAL thread pool.

    `monkeypatch.setattr(pool_instance, "start", ...)` restores by setting the
    old BOUND method on the instance, which then shadows every later
    class-level patch of QThreadPool.start. That let test_tooltip_coverage's
    forbidden runnable really run and abort the whole process (0xC0000409,
    whole-suite chunk, 2026-10-25). Runs after every test, costs nothing.
    """
    yield
    from PyQt6.QtCore import QThreadPool
    pool = QThreadPool.globalInstance()
    shadow = getattr(pool, "__dict__", None)
    if shadow:
        for name in ("start", "tryStart"):
            shadow.pop(name, None)


@pytest.fixture(autouse=True)
def _app_facts_no_machine_scan(monkeypatch):
    """Populating a fake app list must never start a real registry/usage scan."""
    from core.app_facts import AppFactsIndex
    monkeypatch.setattr(AppFactsIndex, '_cached', AppFactsIndex())
    monkeypatch.setattr(AppFactsIndex, '_failure', None)
    monkeypatch.setattr(AppFactsIndex, '_failed_at', float('-inf'))
    monkeypatch.setattr(AppFactsIndex, 'invalidate', classmethod(lambda cls: None))
    yield


class _MemoryVault:
    """Stands in for Windows Credential Manager (core.api_keys): no test may
    read a key the owner stored, or write one into the real vault."""

    def __init__(self):
        self.data = {}

    def read(self, target):
        return self.data.get(target)

    def write(self, target, secret):
        self.data[target] = secret

    def erase(self, target):
        self.data.pop(target, None)


@pytest.fixture(autouse=True)
def _no_real_credential_vault(monkeypatch):
    from core import api_keys
    vault = _MemoryVault()
    monkeypatch.setattr(api_keys, "_VAULT", vault)
    yield vault
