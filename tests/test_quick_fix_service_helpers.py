"""Quick Fix service helpers against a fake Service Control Manager.

Found by running Quick Fix on the owner's PC (2026-12-05):
- CryptSvc and bthserv refused to stop with ERROR_DEPENDENT_SERVICES_RUNNING
  (1051), so "Reset Cryptographic & BITS" and "Restart Bluetooth" restarted
  nothing and still printed "... restarted.".
- Gaming Services is not installed there (ERROR_SERVICE_DOES_NOT_EXIST, 1060),
  and the fix reported four failures for a service that does not exist.
"""
import sys
import types

import pytest

from modules.quick_fix import fix_actions

STOPPED, START_PENDING, RUNNING = 1, 2, 4


class _WinErr(Exception):
    def __init__(self, code, func, msg):
        super().__init__(code, func, msg)
        self.winerror = code


class _FakeScm:
    def __init__(self, services, dependents):
        self.state = dict(services)          # name -> STOPPED/RUNNING
        self.dependents = dependents         # name -> [dependent names, stop order]
        self.log = []
        self.starts_with = {}                # name -> services it brings up itself

    def _check(self, name):
        if name not in self.state:
            raise _WinErr(1060, "GetServiceKeyName",
                          "The specified service does not exist as an installed service.")

    def modules(self):
        scm = self
        svc = types.ModuleType("win32service")
        svc.SERVICE_STOPPED, svc.SERVICE_RUNNING = STOPPED, RUNNING
        svc.SERVICE_START_PENDING = START_PENDING
        svc.SC_MANAGER_CONNECT = 1
        svc.SERVICE_ENUMERATE_DEPENDENTS = 8
        svc.SERVICE_ACTIVE = 1
        svc.OpenSCManager = lambda *a: "scm"
        svc.OpenService = lambda h, name, access: (scm._check(name), name)[1]
        svc.CloseServiceHandle = lambda h: None
        svc.EnumDependentServices = lambda name, kind: [
            (d, d, None) for d in scm.dependents.get(name, [])
            if scm.state.get(d) == RUNNING]

        util = types.ModuleType("win32serviceutil")

        def query(name):
            scm._check(name)
            return (0, scm.state[name])

        def stop(name):
            scm._check(name)
            if any(scm.state.get(d) == RUNNING for d in scm.dependents.get(name, [])):
                raise _WinErr(1051, "ControlService",
                              "A stop control has been sent to a service that "
                              "other running services are dependent on.")
            scm.state[name] = STOPPED
            scm.log.append(("stop", name))

        def start(name):
            scm._check(name)
            if scm.state[name] == RUNNING:
                raise _WinErr(1056, "StartService",
                              "An instance of the service is already running.")
            scm.state[name] = RUNNING
            scm.log.append(("start", name))
            for dep in scm.starts_with.get(name, []):
                scm.state[dep] = RUNNING

        util.QueryServiceStatus = query
        util.StopService = stop
        util.StartService = start
        util.WaitForServiceStatus = lambda name, status, timeout: None
        return {"win32service": svc, "win32serviceutil": util}


@pytest.fixture
def run(monkeypatch):
    def _run(fn, scm):
        for k, v in scm.modules().items():
            monkeypatch.setitem(sys.modules, k, v)
        lines = []
        fix_actions.begin_tracking()
        try:
            fn(lines.append)
        finally:
            failures = fix_actions.end_tracking()
        return lines, failures
    return _run


def test_a_service_with_running_dependents_is_restarted_with_them(run):
    scm = _FakeScm({"bits": RUNNING, "cryptsvc": RUNNING, "AppIDSvc": RUNNING},
                   {"cryptsvc": ["AppIDSvc"]})
    lines, failures = run(fix_actions.reset_crypto_bits, scm)
    assert failures == []
    assert ("stop", "AppIDSvc") in scm.log and ("stop", "cryptsvc") in scm.log
    assert scm.log.index(("stop", "AppIDSvc")) < scm.log.index(("stop", "cryptsvc"))
    # Everything that was running is running again, the dependent after its host.
    assert all(v == RUNNING for v in scm.state.values())
    assert scm.log.index(("start", "cryptsvc")) < scm.log.index(("start", "AppIDSvc"))
    assert lines[-1] == "Cryptographic Services and BITS restarted."


def test_bluetooth_restart_stops_and_restarts_bthserv_dependents(run):
    scm = _FakeScm({"BTAGService": RUNNING, "bthserv": RUNNING,
                    "BluetoothUserService_1a2b": RUNNING},
                   {"bthserv": ["BluetoothUserService_1a2b"]})
    lines, failures = run(fix_actions.restart_bluetooth_stack, scm)
    assert failures == []
    assert all(v == RUNNING for v in scm.state.values())
    assert lines[-1] == "Bluetooth stack restarted."


def test_services_that_are_not_installed_are_skipped_not_failed(run):
    scm = _FakeScm({}, {})
    lines, failures = run(fix_actions.restart_gaming_services, scm)
    assert failures == []
    assert any("not installed" in l for l in lines)
    assert not any("Could not" in l for l in lines)
    assert "restarted" not in lines[-1]


def test_a_failed_step_does_not_end_with_a_success_line(run):
    scm = _FakeScm({"Spooler": RUNNING}, {})

    def refuse(name):
        raise _WinErr(5, "ControlService", "Access is denied.")

    mods = scm.modules()
    mods["win32serviceutil"].StopService = refuse
    scm.modules = lambda: mods
    lines, failures = run(fix_actions.restart_print_spooler, scm)
    assert failures and "could not stop Spooler" in failures[0]
    assert lines[-1].startswith("Not completed")


def test_a_dependent_already_started_by_another_is_not_a_failure(run):
    """Measured on the owner's PC: starting AppIDSvc brings applockerfltr up
    with it, and StartService(applockerfltr) then answered 1056."""
    scm = _FakeScm({"bits": RUNNING, "cryptsvc": RUNNING,
                    "applockerfltr": RUNNING, "AppIDSvc": RUNNING},
                   {"cryptsvc": ["applockerfltr", "AppIDSvc"]})
    scm.starts_with = {"AppIDSvc": ["applockerfltr"]}
    # Our status query races the start AppIDSvc does on its own: it still
    # reads applockerfltr as stopped, and the StartService call then finds it
    # running.
    real = scm.modules
    def mods():
        m = real()
        q, st = m["win32serviceutil"].QueryServiceStatus, m["win32serviceutil"].StartService
        stale = []
        def start(n):
            st(n)
            if n == "AppIDSvc":
                stale.append("applockerfltr")
        m["win32serviceutil"].StartService = start
        m["win32serviceutil"].QueryServiceStatus = (
            lambda n: (0, STOPPED) if n in stale else q(n))
        return m
    scm.modules = mods
    lines, failures = run(fix_actions.reset_crypto_bits, scm)
    assert failures == []
    assert lines[-1] == "Cryptographic Services and BITS restarted."
