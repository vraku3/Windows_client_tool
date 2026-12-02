"""Windows Update service health is read-only and never guesses."""
from modules.updates import wu_health


def status(state):
    return (0x10, state, 0, 0, 0, 0, 0)


def config(start):
    return (0x10, start, 0, "", "", 0, (), "", "")


def test_running_services_and_start_types_are_named():
    row = wu_health.read_service("wuauserv", "Windows Update",
                                 lambda _n: status(4), lambda _n: config(2))
    assert row["state"] == "Running"
    assert row["start_type"] == "Automatic"
    assert row["error"] == ""


def test_a_stopped_automatic_service_is_a_problem_but_manual_is_idle():
    auto_stopped = wu_health.read_service("cryptsvc", "Cryptographic Services",
                                          lambda _n: status(1), lambda _n: config(2))
    assert auto_stopped["state"] == "Stopped"
    assert wu_health.problems([auto_stopped]) == [auto_stopped]
    assert "Cryptographic Services: Stopped" in wu_health.summary([auto_stopped])

    manual_stopped = wu_health.read_service("msiserver", "Windows Installer",
                                            lambda _n: status(1), lambda _n: config(3))
    assert manual_stopped["state"] == "Stopped"
    assert wu_health.problems([manual_stopped]) == []

    disabled = wu_health.read_service("wuauserv", "Windows Update",
                                      lambda _n: status(1), lambda _n: config(4))
    assert wu_health.problems([disabled]) == [disabled]
    assert "Disabled" in wu_health.summary([disabled])


def test_real_native_scm_reads_windows_update_services():
    rows = wu_health.read_all()
    assert len(rows) == len(wu_health.SERVICES)
    assert all(r["state"] != "Unreadable" for r in rows)


def test_an_unreadable_service_keeps_its_reason():
    def refuse(_name):
        raise OSError("Access is denied")

    row = wu_health.read_service("dosvc", "Delivery Optimization",
                                 refuse, lambda _n: config(2))
    assert row["state"] == "Unreadable"
    assert "Access is denied" in row["error"]
    assert wu_health.problems([row]) == [row]


def test_an_unreadable_start_type_does_not_hide_a_running_state():
    def refuse(_name):
        raise OSError("config refused")

    row = wu_health.read_service("cryptsvc", "Cryptographic Services",
                                 lambda _n: status(4), refuse)
    assert row["state"] == "Running"
    assert row["start_type"].startswith("Unreadable")


def test_summary_says_all_healthy_when_they_are():
    rows = [{"label": "A", "state": "Running", "start_type": "Automatic", "error": ""},
            {"label": "B", "state": "Stopped", "start_type": "Manual", "error": ""}]
    assert wu_health.summary(rows) == "All Windows Update services are healthy."
    assert wu_health.problems(rows) == []
