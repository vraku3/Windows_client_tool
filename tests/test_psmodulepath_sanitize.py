"""A PSModulePath inherited from PowerShell 7 must not reach Windows PowerShell.

GitHub's windows-latest runs steps in pwsh; every certificate test then
failed with `Cert:` DriveNotFound, because Windows PowerShell 5.1 loaded
pwsh's copies of its own modules. A person starting the app from a pwsh
window gets the same thing.
"""
from core.system_paths import drop_foreign_psmodulepath

PWSH = (r"C:\Users\me\Documents\PowerShell\Modules;C:\Program Files\PowerShell\Modules;"
        r"c:\program files\powershell\7\Modules;"
        r"C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules")
WINPS = (r"C:\Users\me\Documents\WindowsPowerShell\Modules;"
         r"C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules")


def test_a_pwsh_module_path_is_dropped():
    env = {"PSModulePath": PWSH}
    assert drop_foreign_psmodulepath(env) is True
    assert "PSModulePath" not in env


def test_windows_powershells_own_path_is_kept():
    env = {"PSModulePath": WINPS}
    assert drop_foreign_psmodulepath(env) is False
    assert env["PSModulePath"] == WINPS


def test_no_path_at_all_is_left_alone():
    env = {}
    assert drop_foreign_psmodulepath(env) is False
