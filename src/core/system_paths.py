"""Trusted Windows executable paths, independent of Qt and the environment."""
import ctypes
import os


def cmd_exe() -> str:
    """Command Prompt by trusted absolute path, without PATH or ComSpec lookup."""
    buf = ctypes.create_unicode_buffer(260)
    length = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    if not 0 < length < len(buf):
        raise OSError("the System32 folder could not be read")
    path = os.path.join(buf.value, "cmd.exe")
    if not os.path.isfile(path):
        raise OSError(f"Command Prompt not found at {path}")
    return path


def powershell_exe() -> str:
    """Windows PowerShell by ABSOLUTE path, from GetSystemDirectoryW.

    A bare "powershell.exe" is searched for in the launching program's own folder and the
    current directory before System32 (CreateProcessW's documented order). The portable
    exe runs elevated from a user-writable folder, so a planted powershell.exe beside it
    would run as administrator. %SystemRoot% is not trusted either: a process can inherit
    an altered environment."""
    buf = ctypes.create_unicode_buffer(260)
    length = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    if not 0 < length < len(buf):
        raise OSError("the System32 folder could not be read")
    path = os.path.join(buf.value, "WindowsPowerShell", "v1.0", "powershell.exe")
    if not os.path.isfile(path):
        raise OSError(f"Windows PowerShell not found at {path}")
    return path


def drop_foreign_psmodulepath(environ=None) -> bool:
    """Forget a PSModulePath inherited from PowerShell 7, before any child starts.

    Started from a pwsh window (or a pwsh CI step), this process inherits
    pwsh's PSModulePath, and every Windows PowerShell 5.1 child then loads
    the PowerShell 7 copies of the built-in modules -- which fail, so the
    `Cert:` drive does not exist ("DriveNotFound", measured on GitHub's
    windows-latest) and the certificate pane reads every store as refused.
    With the variable absent, Windows PowerShell builds its own default.
    Returns True when it removed one.
    """
    env = os.environ if environ is None else environ
    value = env.get("PSModulePath", "")
    lowered = value.lower().replace("/", "\\")
    if "\\powershell\\7" in lowered or "\\powershell\\modules" in lowered.replace("windowspowershell", ""):
        del env["PSModulePath"]
        return True
    return False


def system_file(name: str) -> str:
    """A file in System32 by absolute path (eventvwr.msc, perfmon.exe, ...).

    Same reason as powershell_exe(): a bare name is searched for beside the
    (elevated, user-writable) app before System32.
    """
    buf = ctypes.create_unicode_buffer(260)
    length = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    if not 0 < length < len(buf):
        raise OSError("the System32 folder could not be read")
    return os.path.join(buf.value, name)
