"""The update check is on for the public repo, can be turned off, and the
About button reports a failed check as a failure, never as 'up to date'."""
import time
from types import SimpleNamespace as NS

from PyQt6.QtWidgets import QApplication, QTextBrowser

from core import update_checker as uc


def _cfg(**values):
    return NS(get=lambda key, default=None: values.get(key, default))


def test_empty_repo_from_an_old_config_means_the_public_repo():
    assert uc.update_repo(_cfg(**{"app.update_repo": ""})) == uc.DEFAULT_UPDATE_REPO
    assert uc.update_repo(_cfg()) == uc.DEFAULT_UPDATE_REPO
    assert uc.update_repo(None) == uc.DEFAULT_UPDATE_REPO


def test_a_configured_repo_wins_and_the_switch_turns_it_off():
    assert uc.update_repo(_cfg(**{"app.update_repo": " me/fork "})) == "me/fork"
    assert uc.update_repo(_cfg(**{"app.check_updates": False})) == ""


def _wait(cond, timeout_s=5.0):
    deadline = time.monotonic() + timeout_s
    while not cond():
        assert time.monotonic() < deadline, "timed out"
        QApplication.processEvents()
        time.sleep(0.01)


def _about(qapp):
    from modules.about.about_module import AboutModule
    m = AboutModule()
    m.app = NS(app_data_dir="C:/x", config=_cfg())
    m._root = m.create_widget()  # keep the wrapper alive, as MainWindow does
    return m


def test_about_says_when_a_newer_release_exists(qapp, monkeypatch):
    asked = []

    def fake_check(self):
        asked.append(self._repo)
        return uc.UpdateResult(True, "1.0.0", "1.1.0", "https://example.invalid/r", "")

    monkeypatch.setattr(uc.UpdateChecker, "check", fake_check)
    m = _about(qapp)
    m._update_btn.click()
    _wait(lambda: "1.1.0" in m._update_lbl.text())
    assert asked == [uc.DEFAULT_UPDATE_REPO]
    assert "https://example.invalid/r" in m._update_lbl.text()
    assert m._update_btn.isEnabled()


def test_about_reports_a_failed_check_as_a_failure(qapp, monkeypatch):
    monkeypatch.setattr(uc.UpdateChecker, "check", lambda self: uc.UpdateResult(
        False, "1.0.0", "1.0.0", "", "", error="HTTP Error 403: rate limited"))
    m = _about(qapp)
    m._update_btn.click()
    _wait(lambda: "Could not" in m._update_lbl.text())
    assert "latest" not in m._update_lbl.text()


def test_from_source_the_install_button_stays_hidden_and_says_why(qapp, monkeypatch):
    monkeypatch.setattr(uc.UpdateChecker, "check", lambda self: uc.UpdateResult(
        True, "1.0.0", "1.1.0", "https://example.invalid/r", "",
        assets={"WinClientTool-Portable.exe": ("u", 1),
                "WinClientTool-Portable.exe.sha256": ("u", 1)}))
    m = _about(qapp)
    m._update_btn.click()
    _wait(lambda: "1.1.0" in m._update_lbl.text())
    assert not m._install_btn.isVisible()
    assert "git pull" in m._update_lbl.text()


def test_release_notes_open_from_the_whats_new_button(qapp, monkeypatch):
    monkeypatch.setattr(uc.UpdateChecker, "check", lambda self: uc.UpdateResult(
        True, "1.0.0", "1.1.0", "https://example.invalid/r",
        "### Fixes\n\n- keep excluded folders (abc1234)"))
    m = _about(qapp)
    m._update_btn.click()
    _wait(lambda: "1.1.0" in m._update_lbl.text())
    assert not m._notes_btn.isHidden()
    assert "1.1.0" in m._notes_btn.text()
    m._notes_btn.click()
    view = m._notes_dialog.findChild(QTextBrowser)
    assert "keep excluded folders" in view.toPlainText()
    m._notes_dialog.close()


def test_no_notes_no_button(qapp, monkeypatch):
    monkeypatch.setattr(uc.UpdateChecker, "check", lambda self: uc.UpdateResult(
        False, "1.1.0", "1.1.0", "https://example.invalid/r", "  "))
    m = _about(qapp)
    m._update_btn.click()
    _wait(lambda: "latest" in m._update_lbl.text())
    assert m._notes_btn.isHidden()
