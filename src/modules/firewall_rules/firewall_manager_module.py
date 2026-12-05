"""Firewall Rules Manager — view and manage Windows Firewall rules via netsh."""
from core.system_paths import powershell_exe

from modules.firewall_rules.help_widgets import (
    describe_control, describe_headers, describe_cell, explain_widget,
)

import base64
import logging
import ntpath
import os
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from PyQt6.QtCore import QEvent, QObject, Qt, QThreadPool
from PyQt6.QtGui import QColor, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QApplication,
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QLabel, QProgressBar, QLineEdit,
    QComboBox, QMessageBox, QInputDialog, QFileDialog, QDialog,
)

from core.base_module import BaseModule
from core.confirm import confirm_destructive
from core.module_groups import ModuleGroup
from core.semantic_colors import chrome, semantic
from core.table_ui import centered_item, center_header
from core.worker import Worker
from ui.error_banner import ErrorBanner
from core.table_ui import set_role
from modules.firewall_rules import firewall_audit as fa
from ui.glance import GlanceStrip, GlanceTile
from ui.chip_bar import ChipBar
from ui.table_style import apply_table_style

logger = logging.getLogger(__name__)

try:
    from PyQt6 import sip

    def _widget_is_valid(w) -> bool:
        return w is not None and not sip.isdeleted(w)
except ImportError:  # pragma: no cover - PyQt6 always ships sip in this app
    def _widget_is_valid(w) -> bool:
        return w is not None


@dataclass
class FirewallRule:
    name: str
    enabled: str
    direction: str
    action: str
    protocol: str
    local_port: str
    remote_port: str
    program: str
    profile: str


_COLS = [
    "Name", "Enabled", "Direction", "Action",
    "Protocol", "Local Port", "Remote Port", "Program", "Profile",
]
# Widths measured against a real 544-rule dump of this machine at 9pt, not
# guessed: at the old 200/150/80 the Name column clipped 393 rows, Program
# clipped 309 and rendered every path as the useless "C:...", and Profile --
# the narrowest content in the table -- was the stretch section soaking up
# 750px of empty space. These are scaled by the zoom factor, so they are the
# widths at _BASE_FONT_PT, not absolutes.
_COL_WIDTHS = [330, 70, 80, 70, 80, 110, 110, 380, 150]

# Font zoom. The pane starts at the application font size and the user can
# move it; _BASE_FONT_PT is filled in from the running app at build time.
_MIN_FONT_PT = 6
_MAX_FONT_PT = 24
_FONT_CFG_KEY = "firewall.font_point_size"

# No column may swallow the pane on "Fit Columns": one WindowsApps path is
# 645px wide at 9pt and would push Profile off-screen on its own.
_FIT_MAX_WIDTH = 520
# Slack added around a measured text width, so a value does not sit flush
# against the column edge. The same number tests/test_firewall_table_fit.py
# uses in its _needed() helper — they have to agree, or the guard is testing
# a different rule from the one the pane implements.
_FIT_PADDING = 12

# The widest value each column must be able to show, measured live against
# whatever font this display actually renders. Only columns with a definite
# answer appear here.
#
# Indices 1-4 and 8 have a bounded vocabulary: netsh emits exactly these
# words, so "wide enough for the longest of them" is a complete requirement.
# Index 7 (Program) is unbounded, but an ordinary system32 path is the case
# it must not clip — a WindowsApps path is allowed to elide, and every cell
# carries its full value as a tooltip.
#
# Index 0 (Name) is deliberately absent. Sizing it to its widest real value
# puts a 544-rule table at _FIT_MAX_WIDTH on the first row that runs long.
_COL_EXEMPLARS = {
    1: "Enabled",                        # Yes / No, header is the widest
    2: "Direction",                      # In / Out
    3: "Action",                         # Allow / Block
    4: "ICMPv6",                         # TCP / UDP / ICMPv4 / ICMPv6 / Any
    7: r"C:\WINDOWS\system32\CastSrv.exe",
    8: "Domain,Private,Public",          # every profile at once
}


class _CtrlWheelZoom(QObject):
    """Turns Ctrl+wheel over the table into a font-size nudge.

    Lives in its own QObject because BaseModule is a plain ABC and cannot be
    installed as an event filter.
    """

    def __init__(self, nudge: Callable[[int], None], parent=None) -> None:
        super().__init__(parent)
        self._nudge = nudge

    def eventFilter(self, obj, event) -> bool:
        if (event.type() == QEvent.Type.Wheel
                and event.modifiers() & Qt.KeyboardModifier.ControlModifier):
            delta = event.angleDelta().y()
            if delta:
                self._nudge(1 if delta > 0 else -1)
            return True  # swallow it so the table does not also scroll
        return False


# ------------------------------------------------------------------
# netsh data fetching / manipulation
# ------------------------------------------------------------------

# netsh's field names are not the ones you would guess, and every mismatch
# leaves a column silently blank for all ~550 rules rather than erroring:
#   * the plain `show rule` output has NO Program line at all -- it appears
#     only under `verbose`, which is why the Program column and the
#     search-by-program filter had never matched anything;
#   * the names are `Profiles`, `LocalPort`, `RemotePort` -- not the spaced
#     forms. Both spellings are accepted here in case a locale or an older
#     Windows emits the other one.
# Verified against a real 544-rule dump from this machine (0.7s, 540 KB).
_FIELD_MAP = {
    "Rule Name": "name",
    "Enabled": "enabled",
    "Direction": "direction",
    "Action": "action",
    "Protocol": "protocol",
    "LocalPort": "local_port",
    "Local Port": "local_port",
    "RemotePort": "remote_port",
    "Remote Port": "remote_port",
    "Program": "program",
    "Profiles": "profile",
    "Profile": "profile",
}

_FIELD_RE = re.compile(
    r"^\s*(" + "|".join(re.escape(k) for k in _FIELD_MAP) + r"):\s*(.*)$"
)


def fetch_firewall_rules() -> List[FirewallRule]:
    """Parse 'netsh advfirewall firewall show rule name=all verbose'.

    `verbose` is required, not cosmetic: without it netsh omits the Program
    line entirely. It costs nothing measurable (~0.7s for 544 rules here).
    """
    proc = subprocess.run(
        ["netsh", "advfirewall", "firewall", "show", "rule", "name=all", "verbose"],
        capture_output=True, text=True, timeout=120,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    raw = proc.stdout or ""
    rules = _parse_rules(raw)
    # A read that yields no rules is never "no rules": every Windows install
    # ships hundreds. An empty list here is a refusal, a failed call or output
    # we cannot parse (field names are localised -- a non-English Windows
    # prints no "Rule Name:"), and callers verify deletions against this list,
    # so an empty one would confirm a delete that never happened.
    if not rules:
        detail = ((raw or "") + (proc.stderr or "")).strip()[:300]
        raise RuntimeError(
            "could not read the firewall rules (netsh exit %d)%s" % (
                proc.returncode,
                ": " + detail if detail else "")
            + ("" if proc.returncode else
               " -- the output could not be parsed; only English netsh output is understood"))
    return rules


def _parse_rules(raw: str) -> List[FirewallRule]:
    """Split netsh output into FirewallRule dataclass instances."""
    rules: List[FirewallRule] = []
    # Rules are separated by blank lines; each block starts with Rule Name:
    blocks = re.split(r"\n\s*\n", raw)

    for block in blocks:
        data: dict = {}
        for line in block.split("\n"):
            if not line.strip():
                continue
            # Format: "  Field Name:        value"
            m = _FIELD_RE.match(line)
            if m:
                data[_FIELD_MAP[m.group(1)]] = m.group(2).strip()

        if data.get("name"):
            rules.append(FirewallRule(
                name=data.get("name", ""),
                enabled=data.get("enabled", ""),
                direction=data.get("direction", ""),
                action=data.get("action", ""),
                protocol=data.get("protocol", ""),
                local_port=data.get("local_port", ""),
                remote_port=data.get("remote_port", ""),
                program=data.get("program", ""),
                profile=data.get("profile", ""),
            ))
    return rules


# ------------------------------------------------------------------
# Addressing a rule for modification
# ------------------------------------------------------------------
#
# netsh CANNOT address every rule it lists. Store-app rules are named with an
# MRT indirect string -- `@{Package_1.2.3_x64__abc?ms-resource://Pkg/Res/Name}`
# -- and `netsh ... name=<that string>` answers "No rules match the specified
# criteria." So does the *resolved* form ("Windows Calculator"). 33 of the 355
# distinct rule names on this machine are like this, and double-clicking any of
# them used to raise CalledProcessError, surfacing as a bare
# "returned non-zero exit status 1".
#
# Netsh remains the fast listing source. All individual modifications use
# the unique registry ID through PowerShell, including Store-app rules.


def _mrt_lookup(indirect: str) -> str:
    """Resolve one MRT indirect string to its display name via SHLoadIndirectString.

    Returns "" when MRT cannot resolve it -- the referenced package is not
    installed on this machine. Kept separate from `resolve_display_name` so
    tests can pin resolution without loading system DLLs.
    """
    try:
        import ctypes
        from ctypes import wintypes

        fn = ctypes.WinDLL("shlwapi.dll").SHLoadIndirectString
        fn.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.UINT,
                       ctypes.c_void_p]
        buf = ctypes.create_unicode_buffer(1024)
        if fn(indirect, buf, len(buf), None) == 0 and buf.value:
            return buf.value
    except Exception:
        logger.warning("Could not resolve indirect rule name %r", indirect,
                       exc_info=True)
    return ""


def resolve_display_name(name: str) -> str:
    """Resolve an `@{Package?ms-resource://...}` rule name to its display name.

    Returns the input unchanged for ordinary names, and also if resolution
    fails -- the caller is no worse off than before.
    """
    if not name.startswith("@{"):
        return name
    return _mrt_lookup(name) or name


def _powershell_exact_id(rule_id: str, action: str) -> Tuple[bool, str]:
    """Pipe exactly ONE rule, selected by its ID, into `action`.

    `-Name` is NOT an exact selector: it accepts wildcards, so an ID containing
    `*`, `?` or `[` (third-party installers pick these IDs) would reach other
    rules too. The rule is therefore found by an exact, case-sensitive compare
    in the local PersistentStore -- the store the registry IDs come from, so a
    Group Policy rule can never be the one changed -- and anything but one
    match is refused before the action runs.

    The ID is passed in an environment variable, never in the command text:
    Windows PowerShell also ends a single-quoted string at the typographic
    quotes U+2018-U+201B (measured here: `'a’; Write-Output X; ’b'` ran
    the Write-Output), so escaping only the ASCII quote let an ID run code.
    """
    if not rule_id or "\0" in rule_id:
        return False, "This rule ID contains a NUL character and cannot be addressed."
    command = (
        "$ErrorActionPreference = 'Stop'; "
        "$r = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop"
        " | Where-Object { $_.Name -ceq $env:WCT_FW_RULE_ID }); "
        "if ($r.Count -ne 1) { throw ('expected exactly one rule with this ID, found ' + $r.Count) }; "
        "$id = [System.Management.Automation.WildcardPattern]::Escape($env:WCT_FW_RULE_ID); "
        "%s -Name $id -PolicyStore PersistentStore -ErrorAction Stop" % action)
    env = dict(os.environ, WCT_FW_RULE_ID=rule_id)
    try:
        proc = subprocess.run(
            [powershell_exe(), "-NoProfile", "-NonInteractive", "-EncodedCommand",
             base64.b64encode(command.encode("utf-16-le")).decode("ascii")],
            capture_output=True, text=True, timeout=90, env=env,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        logger.warning("Firewall action %r on rule %r timed out", action, rule_id)
        return False, "PowerShell did not answer within 90 s -- the change may or may not have happened."
    except OSError as exc:
        logger.warning("Firewall action %r on rule %r: PowerShell could not start: %s",
                       action, rule_id, exc)
        return False, "PowerShell could not be started (%s) -- nothing was changed." % exc
    output = ((proc.stdout or "") + (proc.stderr or "")).strip()
    if proc.returncode == 0 and "ErrorRecord" not in output:
        return True, output
    if "found 0" in output:
        output += ("\n\nThe rule is in the local registry but not in the local firewall store: "
                   "it may have been changed by policy or by another program. Refresh and try again.")
    return False, output or "PowerShell exited with code %d" % proc.returncode


def set_rule_enabled_by_id(rule_id: str, enable: bool) -> Tuple[bool, str]:
    """Enable or disable only the rule with this unique ID."""
    return _powershell_exact_id(
        rule_id, "Set-NetFirewallRule -Enabled %s" % ("True" if enable else "False"))


def delete_rule_by_id(rule_id: str) -> Tuple[bool, str]:
    """Keep a restorable copy before deleting this unique ID (on the worker)."""
    try:
        path = export_rule_by_id(rule_id)
    except (OSError, ValueError) as exc:
        logger.warning("Could not back up firewall rule %r: %s", rule_id, exc)
        return False, "Not attempted: could not save a restorable copy of this rule: %s" % exc
    ok, message = _powershell_exact_id(rule_id, "Remove-NetFirewallRule")
    recovery = ("Restorable copy: %s\nRe-importing requires elevation. Windows Firewall picks "
                "the rule up on its next policy refresh; restarting the firewall service or "
                "a reboot re-reads the policy." % path)
    return ok, "\n".join(part for part in (message, recovery) if part)


def export_rule_by_id(rule_id: str) -> Path:
    """Read the exact REG_SZ fresh and write one value in regedit's format."""
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, fa._POLICY + r"\FirewallRules") as key:
        value, kind = winreg.QueryValueEx(key, rule_id)
    if kind != winreg.REG_SZ or not isinstance(value, str):
        raise ValueError("The rule value is not REG_SZ.")
    if any(c in rule_id or c in value for c in ("\0", "\r", "\n")):
        raise ValueError("The rule contains characters that cannot be saved as a quoted REG_SZ.")
    appdata = os.environ.get("APPDATA")
    if not appdata:
        raise OSError("APPDATA is not set.")
    folder = Path(appdata) / "WindowsTweaker" / "firewall" / "deleted-rules"
    folder.mkdir(parents=True, exist_ok=True)
    safe_id = re.sub(r'[^A-Za-z0-9_.{}-]', "_", rule_id)[:100] or "rule"
    path = folder / (datetime.now().strftime("%Y%m%d-%H%M%S-%f") + "-" + safe_id + ".reg")

    def escape(text):
        return text.replace("\\", "\\\\").replace('"', '\\"')

    text = ('Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\' +
            fa._POLICY + '\\FirewallRules]\r\n"' + escape(rule_id) + '"="' + escape(value) + '"\r\n')
    with path.open("x", encoding="utf-16", newline="") as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())
    logger.info("firewall: saved rule id=%r to %s", rule_id, path)
    return path


def confirm_rule_id(rule_id: str, key: tuple,
                    listed: Optional[List["FirewallRule"]] = None) -> Tuple[bool, str]:
    """Re-check, just before acting, that `rule_id` still names the row's rule.

    The ID was attached when the table was filled; rules can be added,
    renamed or imported since (several action callbacks reload the table
    without a fresh registry read). Act only if a FRESH registry read still
    maps the row's key to this same ID alone, and netsh lists exactly one rule
    under that key -- a second one may be a Group Policy rule this store does
    not hold. `listed` is read fresh from netsh when not given.
    """
    from modules.firewall_rules import firewall_audit as fa
    try:
        rules, extras = fa.read_registry_rules(fa.resolve_indirect)
        if listed is None:
            listed = fetch_firewall_rules()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        logger.warning("Could not re-read firewall rules before acting: %s", exc)
        return False, "Could not re-read the firewall rules: %s" % exc
    counts = fa.listed_key_counts(listed)
    if fa.unique_rule_id(key, fa.rule_ids_index(rules, extras), counts) != rule_id:
        return False, "The rule list changed since it was loaded -- refresh and try again."
    return True, ""


def act_on_rule_by_id(rule_id: str, key: tuple, enable: Optional[bool]):
    """Delete (`enable` None) or toggle ONE rule by ID -> (ok, message, rules, snap).

    `rules` is a fresh netsh list, or None when it could not be re-read, and
    `snap` the registry snapshot read with it, so the table's IDs come from the
    same moment as its rows; the by-ID read-back decides `ok` either way. Logged at INFO with the ID so
    "who removed that rule" can be answered from app.log.
    """
    from modules.firewall_rules import firewall_audit as fa
    what = "delete" if enable is None else ("enable" if enable else "disable")
    ok, message = confirm_rule_id(rule_id, key)
    if not ok:
        logger.info("firewall: %s id=%r not attempted: %s", what, rule_id, message)
        return False, "Not attempted: " + message, _try_fetch_rules(), fa.take_snapshot()
    if enable is None:
        ok, message = delete_rule_by_id(rule_id)
    else:
        ok, message = set_rule_enabled_by_id(rule_id, enable)
    if not ok and message.startswith("Not attempted:"):
        return False, message, _try_fetch_rules(), fa.take_snapshot()
    verified, reason = fa.verify_rule_by_id(rule_id, enable)
    message = "\n".join(part for part in (message, reason) if part)
    logger.info("firewall: %s id=%r command_ok=%s verified=%s%s", what, rule_id, ok, verified,
                "" if verified else " -- " + message.replace("\n", " | ")[:500])
    # A refused command must never be reported as successful, even if another
    # program changed the registry to the requested state at the same time.
    return ok and verified, message, _try_fetch_rules(), fa.take_snapshot()


def _try_fetch_rules() -> Optional[List["FirewallRule"]]:
    try:
        return fetch_firewall_rules()
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        logger.warning("Could not re-read the firewall rules after an action: %s", exc)
        return None


def set_rule_enabled(rule_id: str, enable: bool) -> Tuple[bool, str]:
    """Change one unique rule ID and verify its registry value."""
    ok, message = set_rule_enabled_by_id(rule_id, enable)
    verified, reason = fa.verify_rule_by_id(rule_id, enable)
    return ok and verified, "\n".join(filter(None, (message, reason)))


def set_group_enabled(group_name: str, enable: bool) -> Tuple[bool, str]:
    """Enable or disable every rule in a named group with one call.

    `netsh advfirewall firewall set rule group=<name> new enable=yes|no` is a
    real, documented selector distinct from `name=` (confirmed live: a
    nonexistent group answers "No rules match the specified criteria." while
    a real one -- e.g. "Remote Assistance" -- gets past that check and only
    then reports the elevation requirement, so the matching itself works
    unelevated). `Set-NetFirewallRule -Group` is the PowerShell fallback for
    a group name netsh's quoting cannot carry, the same shape as
    `set_rule_enabled`'s per-rule fallback above.
    """
    escaped = group_name.replace('"', '\\"')
    ok, message = _run_netsh(
        ["advfirewall", "firewall", "set", "rule", 'group="%s"' % escaped,
         "new", "enable=%s" % ("yes" if enable else "no")]
    )
    if ok:
        return True, message

    ps_escaped = group_name.replace("'", "''")
    command = "Set-NetFirewallRule -Group '%s' -Enabled %s -ErrorAction Stop" % (
        ps_escaped, "True" if enable else "False")
    proc = subprocess.run(
        [powershell_exe(), "-NoProfile", "-Command", command],
        capture_output=True, text=True, timeout=60,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    output = ((proc.stdout or "") + (proc.stderr or "")).strip()
    if proc.returncode == 0 and "ErrorRecord" not in output:
        return True, output
    ps_message = output or "Set-NetFirewallRule exited with code %d" % proc.returncode
    return False, "netsh: %s\nPowerShell: %s" % (message, ps_message)


def delete_rule(rule_id: str) -> Tuple[bool, str]:
    """Delete one unique rule ID and verify that registry value is absent."""
    ok, message = delete_rule_by_id(rule_id)
    verified, reason = fa.verify_rule_by_id(rule_id)
    return ok and verified, "\n".join(filter(None, (message, reason)))


def _netsh_or_raise(args: List[str], what: str) -> str:
    """Run netsh, and raise with ITS words when it refuses.

    check=True raises CalledProcessError, whose message is
    "returned non-zero exit status 1" -- while netsh has already written the
    reason ("The requested operation requires elevation.", "A rule with the
    same name already exists.") to stdout, where check=True discards it. These
    calls run inside a Worker whose error signal goes straight to the user, so
    the number was all anybody saw.
    """
    ok, output = _run_netsh(args)
    if ok:
        return output
    raise RuntimeError(f"{what}: {output}" if output else
                       f"{what}: netsh gave no reason")


def netsh_block_program(exe_path: str) -> None:
    rule_name = f"Block {Path(exe_path).stem}"
    _netsh_or_raise(
        ["advfirewall", "firewall", "add", "rule",
         f"name={rule_name}",
         "dir=out", "action=block",
         f"program={exe_path}", "enable=yes"],
        f"could not block {Path(exe_path).name}")


def netsh_open_port(port: int, direction: str = "in") -> None:
    name = f"Allow {direction.title()} Port {port}"
    _netsh_or_raise(
        ["advfirewall", "firewall", "add", "rule",
         f"name={name}",
         f"dir={direction}", "action=allow",
         f"localport={port}", "protocol=tcp", "enable=yes"],
        f"could not open port {port}")


def netsh_export_rules(path: str) -> None:
    _netsh_or_raise(["advfirewall", "export", f'"{path}"'],
                    "could not export the firewall rules")


def _require_policy_file(path: str) -> None:
    """An export counts only when the file is there and not empty."""
    try:
        size = os.path.getsize(path)
    except OSError as e:
        raise RuntimeError(f"the export did not produce {path}: {e}") from e
    if size <= 0:
        raise RuntimeError(f"the export produced an empty file: {path}")


def _policy_backup_path() -> str:
    from datetime import datetime
    root = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"),
                        "WindowsTweaker", "firewall-backups")
    return os.path.join(root, f"policy-{datetime.now():%Y%m%d-%H%M%S}.wfw")


def netsh_import_rules(path: str) -> None:
    _netsh_or_raise(["advfirewall", "import", f'"{path}"'],
                    "could not import the firewall rules")


# ------------------------------------------------------------------
# Unblocking — finding and removing *block* rules by program or folder
# ------------------------------------------------------------------
#
# Windows Firewall has no notion of a blocked folder: rules name an executable.
# "Unblock a folder" therefore means "remove every block rule whose program
# lives under this folder", which is what find_block_rules_in_folder does.

# What netsh writes in the Program column for a rule that is not scoped to an
# executable on disk. "System" is kernel-mode traffic (real rules use it — 144
# of the 544 on this machine), and it is a literal, not a path.
_ANY_PROGRAM = {"", "any", "system"}

# The show-rule output says In/Out; the delete verb wants in/out.
_DIRECTION_FLAGS = {"in": "in", "inbound": "in", "out": "out", "outbound": "out"}


def normalize_program_path(path: str) -> str:
    """Case-folded, env-expanded, separator-normalised path, for comparison only.

    netsh reports plenty of built-in rules with the variable unexpanded
    (%SystemRoot%\\system32\\svchost.exe), so a raw string compare against a
    path chosen in a file dialog silently misses them. ntpath is used
    explicitly rather than os.path so the comparison is Windows-shaped even
    when these functions are exercised off Windows.
    """
    if not path:
        return ""
    expanded = os.path.expandvars(path.strip().strip('"'))
    if not expanded:
        return ""
    return ntpath.normcase(ntpath.normpath(expanded))


def _is_program_scoped(rule: "FirewallRule") -> bool:
    return rule.program.strip().lower() not in _ANY_PROGRAM


def find_block_rules_for_program(rules: List["FirewallRule"],
                                 exe_path: str) -> List["FirewallRule"]:
    """Every Block rule pointing at exactly this executable, in either direction."""
    target = normalize_program_path(exe_path)
    if not target:
        return []
    return [
        r for r in rules
        if r.action == "Block"
        and _is_program_scoped(r)
        and normalize_program_path(r.program) == target
    ]


def find_block_rules_in_folder(rules: List["FirewallRule"],
                               folder: str) -> List["FirewallRule"]:
    """Every Block rule whose program lives anywhere under this folder."""
    root = normalize_program_path(folder)
    if not root:
        return []
    prefix = root.rstrip("\\") + "\\"
    matches = []
    for r in rules:
        if r.action != "Block" or not _is_program_scoped(r):
            continue
        if normalize_program_path(r.program).startswith(prefix):
            matches.append(r)
    return matches


def _run_netsh(args: List[str]) -> Tuple[bool, str]:
    """Run a netsh subcommand, returning (rc == 0, combined output).

    The caller must NOT treat the boolean as proof the rule is gone — netsh
    reports "No rules match the specified criteria." on stdout with a non-zero
    exit, and locale affects the wording. The real check is re-reading the
    rules afterwards, which is what the module does.
    """
    proc = subprocess.run(
        ["netsh"] + args,
        capture_output=True, text=True, timeout=60,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    output = ((proc.stdout or "") + (proc.stderr or "")).strip()
    if proc.returncode == 0:
        return True, output
    return False, output or "netsh exited with code %d" % proc.returncode


def delete_matching_rule(rule: "FirewallRule") -> Tuple[bool, str]:
    """Resolve a fresh unique registry ID before removing one block rule."""
    try:
        rules, extras = fa.read_registry_rules(fa.resolve_indirect)
        listed = fetch_firewall_rules()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        logger.warning("Could not resolve firewall rule ID: %s", exc)
        return False, "Could not read the rule ID: %s" % exc
    key = fa.rule_key(rule)
    rule_id = fa.unique_rule_id(key, fa.rule_ids_index(rules, extras),
                                fa.listed_key_counts(listed))
    if not rule_id:
        return False, "No unique rule ID -- refresh before changing this rule."
    ok, message, _, _ = act_on_rule_by_id(rule_id, key, None)
    return ok, message


def unblock_rules(rules: List["FirewallRule"]) -> Tuple[int, List[str]]:
    """Delete each of the given rules. Returns (deleted_count, error lines).

    Keeps going after a failure so one protected rule does not abandon the
    rest, and collapses duplicate listing rows: a rule present on several
    profiles can appear more than once but its unique ID is deleted once.
    """
    deleted = 0
    errors: List[str] = []
    seen = set()
    for r in rules:
        key = fa.rule_key(r)
        if key in seen:
            continue
        seen.add(key)
        ok, message = delete_matching_rule(r)
        if ok:
            deleted += 1
        else:
            errors.append("%s: %s" % (r.name, message))
    return deleted, errors


# ------------------------------------------------------------------
# Rule Groups dialog
# ------------------------------------------------------------------

_GROUP_COLS = ["Group", "Total", "Enabled", "Disabled", "State"]


class _GroupsDialog(QDialog):
    """Bulk enable/disable every rule in a named group at once.

    Windows groups related rules under one name (`netsh`'s "Grouping:", the
    registry's `EmbedCtxt`) -- "Network Discovery", "Remote Assistance",
    "File and Printer Sharing". Measured on this real machine (529 rules,
    109 groups): 3 groups are MIXED -- some rules enabled, some not --
    including Network Discovery at 22 enabled / 30 disabled, which is not a
    state a person chose rule-by-rule but the residue of Windows' own
    per-network-profile toggling. This dialog surfaces that and lets one
    click resolve it, rather than hunting through hundreds of individual
    rows for the ones sharing a name.
    """

    def __init__(self, parent: QWidget, groups: List["fa.GroupInfo"],
                toggle: Callable[[str, bool], None]) -> None:
        super().__init__(parent)
        self.setWindowTitle("Firewall Rule Groups")
        self.resize(620, 460)
        self._toggle = toggle

        layout = QVBoxLayout(self)
        info = QLabel(
            "Enable or disable every rule in a group with one action -- the "
            "same unit netsh's own group= selector addresses. Mixed groups "
            "(some rules on, some off) are listed first."
        )
        info.setWordWrap(True)
        set_role(info, "muted")
        layout.addWidget(info)

        search_row = QHBoxLayout()
        self._filter_edit = QLineEdit()
        self._filter_edit.setObjectName("_filter_edit")
        self._filter_edit.setPlaceholderText("Filter groups...")
        self._filter_edit.textChanged.connect(self._apply_filter)
        describe_control(self._filter_edit, '_filter_edit')
        search_row.addWidget(self._filter_edit)
        layout.addLayout(search_row)

        self._table = QTableWidget(0, len(_GROUP_COLS))
        self._table.setHorizontalHeaderLabels(_GROUP_COLS)
        describe_headers(self._table)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setAlternatingRowColors(True)
        header = self._table.horizontalHeader()
        header.setStretchLastSection(False)
        for i in range(len(_GROUP_COLS)):
            header.setSectionResizeMode(i, QHeaderView.ResizeMode.Interactive)
        self._table.setColumnWidth(0, 240)
        self._table.setColumnWidth(1, 80)
        self._table.setColumnWidth(2, 80)
        self._table.setColumnWidth(3, 80)
        self._table.setColumnWidth(4, 100)
        center_header(self._table)
        layout.addWidget(self._table, 1)

        btn_row = QHBoxLayout()
        self._enable_btn = QPushButton("Enable Group")
        describe_control(self._enable_btn, '_enable_btn')
        self._disable_btn = QPushButton("Disable Group")
        describe_control(self._disable_btn, '_disable_btn')
        btn_row.addWidget(self._enable_btn)
        btn_row.addWidget(self._disable_btn)
        btn_row.addStretch()
        close_btn = QPushButton("Close")
        describe_control(close_btn, 'close_btn')
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

        self._status_lbl = QLabel("")
        set_role(self._status_lbl, "muted")
        layout.addWidget(self._status_lbl)

        self._enable_btn.clicked.connect(lambda: self._on_toggle(True))
        self._disable_btn.clicked.connect(lambda: self._on_toggle(False))
        self._table.itemSelectionChanged.connect(self._update_buttons)

        self.set_groups(groups)
        self._update_buttons()
        explain_widget(self)

    def set_groups(self, groups: List["fa.GroupInfo"]) -> None:
        self._groups = groups
        self._apply_filter()

    def _apply_filter(self) -> None:
        query = self._filter_edit.text().strip().lower() if hasattr(self, "_filter_edit") else ""
        filtered = [g for g in self._groups if not query or query in g.name.lower()]
        self._table.setRowCount(len(filtered))
        for row, g in enumerate(filtered):
            state = "Mixed" if g.mixed else ("On" if g.enabled else "Off")
            vals = [g.name, str(g.total), str(g.enabled), str(g.disabled), state]
            for col, val in enumerate(vals):
                item = centered_item(val, sortable=(col == 0))
                if col == 0:
                    item.setData(Qt.ItemDataRole.UserRole, g)
                elif col == 4:
                    if g.mixed:
                        item.setForeground(QColor(semantic("warning")))
                    elif g.enabled:
                        item.setForeground(QColor(semantic("success")))
                    else:
                        item.setForeground(QColor(semantic("error")))
                self._table.setItem(row, col, item)
                describe_cell(self._table, col, self._table.item(row, col))
        self._update_buttons()

    def _selected_group(self) -> Optional["fa.GroupInfo"]:
        items = self._table.selectedItems()
        if not items:
            return None
        row = items[0].row()
        item0 = self._table.item(row, 0)
        if item0 is not None:
            g = item0.data(Qt.ItemDataRole.UserRole)
            if g is not None:
                return g
        if row >= len(self._groups):
            return None
        return self._groups[row]

    def _update_buttons(self) -> None:
        has = self._selected_group() is not None
        self._enable_btn.setEnabled(has)
        self._disable_btn.setEnabled(has)

    def _on_toggle(self, enable: bool) -> None:
        group = self._selected_group()
        if group is None:
            return
        self._enable_btn.setEnabled(False)
        self._disable_btn.setEnabled(False)
        self._status_lbl.setText(
            "%s group '%s'..." % ("Enabling" if enable else "Disabling", group.name))
        self._toggle(group.name, enable)

    def report(self, group_name: str, ok: bool, message: str) -> None:
        if ok:
            self._status_lbl.setText("Group '%s' updated." % group_name)
        else:
            self._status_lbl.setText("Could not update group '%s'." % group_name)
            QMessageBox.warning(
                self, "Could Not Change Group",
                "Windows would not change every rule in this group:\n%s\n\n%s"
                % (group_name, message),
            )
        self._update_buttons()


# ------------------------------------------------------------------
# Module
# ------------------------------------------------------------------

class FirewallManagerModule(BaseModule):
    name = "Firewall Rules"
    icon = "🛡️"
    description = "View and manage Windows Firewall rules"
    group = ModuleGroup.MANAGE
    requires_admin = True

    def create_widget(self) -> QWidget:
        outer = QWidget()
        layout = QVBoxLayout(outer)
        layout.setContentsMargins(8, 8, 8, 8)

        self._error_banner = ErrorBanner()
        self._error_banner.hide()
        layout.addWidget(self._error_banner)

        # ---- Toolbar ----
        toolbar = QHBoxLayout()

        self._refresh_btn = QPushButton("Refresh")
        describe_control(self._refresh_btn, '_refresh_btn')
        self._block_btn = QPushButton("Block Program")
        describe_control(self._block_btn, '_block_btn')
        self._unblock_btn = QPushButton("Unblock Program")
        describe_control(self._unblock_btn, '_unblock_btn')
        self._unblock_btn.setToolTip(
            "Remove every firewall block rule that targets a chosen executable"
        )
        self._unblock_folder_btn = QPushButton("Unblock Folder")
        describe_control(self._unblock_folder_btn, '_unblock_folder_btn')
        self._unblock_folder_btn.setToolTip(
            "Remove every firewall block rule whose program lives under a chosen folder"
        )
        self._open_port_btn = QPushButton("Open Port")
        describe_control(self._open_port_btn, '_open_port_btn')
        self._delete_btn = QPushButton("Delete Rule")
        describe_control(self._delete_btn, '_delete_btn')
        self._export_btn = QPushButton("Export Rules")
        describe_control(self._export_btn, '_export_btn')
        self._import_btn = QPushButton("Import Rules")
        describe_control(self._import_btn, '_import_btn')
        self._search_edit = QLineEdit()
        describe_control(self._search_edit, '_search_edit')
        self._search_edit.setPlaceholderText("Search name or program...")
        self._search_edit.setMaximumWidth(220)
        self._search_edit.setMinimumWidth(160)

        self._dir_combo = QComboBox()
        describe_control(self._dir_combo, '_dir_combo')
        self._dir_combo.addItems(["All", "Inbound", "Outbound"])

        self._action_combo = QComboBox()
        describe_control(self._action_combo, '_action_combo')
        self._action_combo.addItems(["All", "Allow", "Block"])

        self._profile_combo = QComboBox()
        describe_control(self._profile_combo, '_profile_combo')
        self._profile_combo.addItems(["All", "Domain", "Private", "Public"])

        self._delete_btn.setEnabled(False)

        # Text size controls. Ctrl+wheel and Ctrl+/Ctrl- do the same thing,
        # but neither is discoverable, so the buttons carry the shortcuts in
        # their tooltips.
        self._zoom_out_btn = QPushButton("A-")
        describe_control(self._zoom_out_btn, '_zoom_out_btn')
        self._zoom_out_btn.setToolTip("Smaller text (Ctrl+- or Ctrl+wheel down)")
        self._zoom_out_btn.setFixedWidth(32)
        self._zoom_in_btn = QPushButton("A+")
        describe_control(self._zoom_in_btn, '_zoom_in_btn')
        self._zoom_in_btn.setToolTip("Larger text (Ctrl++ or Ctrl+wheel up)")
        self._zoom_in_btn.setFixedWidth(32)
        self._zoom_reset_btn = QPushButton("A")
        describe_control(self._zoom_reset_btn, '_zoom_reset_btn')
        self._zoom_reset_btn.setToolTip("Reset text size (Ctrl+Alt+0)")
        self._zoom_reset_btn.setFixedWidth(28)
        self._fit_btn = QPushButton("Fit Columns")
        describe_control(self._fit_btn, '_fit_btn')
        self._fit_btn.setToolTip(
            "Widen every column to its widest visible value (capped so one "
            "long path cannot push the rest off-screen)"
        )

        for btn in (self._refresh_btn, self._block_btn, self._unblock_btn,
                    self._unblock_folder_btn, self._open_port_btn,
                    self._delete_btn, self._export_btn, self._import_btn):
            toolbar.addWidget(btn)
        toolbar.addStretch()
        toolbar.addWidget(self._zoom_out_btn)
        toolbar.addWidget(self._zoom_reset_btn)
        toolbar.addWidget(self._zoom_in_btn)
        layout.addLayout(toolbar)

        # Filters on their own row: eight action buttons plus three combos, a
        # search box and four more buttons never fit one row at an ordinary
        # window width, and the overflow ran off the right edge.
        filters = QHBoxLayout()
        filters.addWidget(QLabel("Direction:"))
        filters.addWidget(self._dir_combo)
        filters.addWidget(QLabel("Action:"))
        filters.addWidget(self._action_combo)
        filters.addWidget(QLabel("Profile:"))
        filters.addWidget(self._profile_combo)
        filters.addWidget(self._search_edit)
        filters.addStretch()
        filters.addWidget(self._fit_btn)
        layout.addLayout(filters)

        # ---- Progress ----
        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setFixedHeight(4)
        self._progress.hide()
        layout.addWidget(self._progress)

        # ---- Table ----
        self._table = QTableWidget(0, len(_COLS))
        self._table.setHorizontalHeaderLabels(_COLS)
        describe_headers(self._table)
        self._table.setSortingEnabled(True)
        self._table.setAlternatingRowColors(True)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        # A path elided on the right collapses to "C:..." and tells the user
        # nothing; elided in the middle it still shows the drive and the exe.
        self._table.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self._table.setWordWrap(False)

        header = self._table.horizontalHeader()
        # Interactive, not Fixed: Fixed silently refuses the drag, so there
        # was no way for the user to widen a column that did not fit.
        for i in range(len(_COLS)):
            header.setSectionResizeMode(i, QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(False)
        header.setMinimumSectionSize(24)
        center_header(self._table)

        layout.addWidget(self._table, 1)

        # ---- Status bar ----
        self._status_lbl = QLabel("Click Refresh to load firewall rules.")
        set_role(self._status_lbl, "muted")
        layout.addWidget(self._status_lbl)

        # ---- Text size ----
        self._base_font_pt = self._resolve_base_font_pt(outer)
        self._font_pt = self._load_saved_font_pt()
        self._apply_font()
        self._install_zoom_shortcuts(outer)
        # BaseModule is not a QObject, so the wheel filter needs its own.
        self._wheel_filter = _CtrlWheelZoom(self._nudge_font, outer)
        self._table.viewport().installEventFilter(self._wheel_filter)

        self._all_rules: List[FirewallRule] = []
        self._outer = outer
        self._snap = fa.Snapshot()
        self._extras_map: dict = {}
        self._rule_ids_map: dict = {}
        self._chip = "all"
        self._build_audit_ui(layout, toolbar)

        # ---- Signal connections ----
        self._refresh_btn.clicked.connect(self._do_refresh)
        self._block_btn.clicked.connect(self._block_program)
        self._unblock_btn.clicked.connect(self._unblock_program)
        self._unblock_folder_btn.clicked.connect(self._unblock_folder)
        self._open_port_btn.clicked.connect(self._open_port)
        self._delete_btn.clicked.connect(self._delete_rule)
        self._export_btn.clicked.connect(self._export_rules)
        self._import_btn.clicked.connect(self._import_rules)
        self._search_edit.textChanged.connect(self._apply_filter)
        self._dir_combo.currentTextChanged.connect(self._apply_filter)
        self._action_combo.currentTextChanged.connect(self._apply_filter)
        self._profile_combo.currentTextChanged.connect(self._apply_filter)
        self._table.itemSelectionChanged.connect(self._on_selection_changed)
        self._table.itemDoubleClicked.connect(self._on_double_click)
        self._zoom_in_btn.clicked.connect(lambda: self._nudge_font(1))
        self._zoom_out_btn.clicked.connect(lambda: self._nudge_font(-1))
        self._zoom_reset_btn.clicked.connect(self._reset_font)
        self._fit_btn.clicked.connect(self._fit_columns)

        explain_widget(outer, introduction=True)
        return outer

    # ------------------------------------------------------------------
    # Text size
    # ------------------------------------------------------------------

    def _resolve_base_font_pt(self, widget: QWidget) -> int:
        """The application's own point size, or 9 if Qt reports pixels."""
        for font in (widget.font(),
                     QApplication.instance().font() if QApplication.instance()
                     else widget.font()):
            pt = font.pointSize()
            if pt > 0:
                return pt
        return 9

    def _load_saved_font_pt(self) -> int:
        saved = None
        if self.app is not None:
            try:
                saved = self.app.config.get(_FONT_CFG_KEY, None)
            except Exception:
                logger.debug("Ignored config read failure", exc_info=True)
        try:
            pt = int(saved)
        except (TypeError, ValueError):
            pt = self._base_font_pt
        return max(_MIN_FONT_PT, min(_MAX_FONT_PT, pt))

    def _save_font_pt(self) -> None:
        if self.app is None:
            return
        try:
            self.app.config.set(_FONT_CFG_KEY, self._font_pt)
        except Exception:
            logger.debug("Ignored config write failure", exc_info=True)

    def _apply_font(self) -> None:
        """Push the current size into the table, its header and the status bar.

        Row height and column widths both move with it -- a bigger font in a
        fixed-height row just clips the descenders, and a bigger font in the
        old widths clips more text, not less.
        """
        font = self._table.font()
        font.setPointSize(self._font_pt)
        self._table.setFont(font)

        header_font = self._table.horizontalHeader().font()
        header_font.setPointSize(self._font_pt)
        self._table.horizontalHeader().setFont(header_font)
        self._table.verticalHeader().setFont(header_font)
        self._status_lbl.setFont(header_font)

        # Proportional to the line height: "line + 10" stayed at or under the
        # table's 30px default up to 13pt, so the row did not grow at all.
        line = self._table.fontMetrics().height()
        self._table.verticalHeader().setDefaultSectionSize(int(round(line * 1.6)) + 6)

        scale = self._font_pt / float(self._base_font_pt or 9)
        for i, width in enumerate(_COL_WIDTHS):
            # The tuned constant scaled by point size, but never narrower
            # than this display actually needs — see _measured_floor.
            self._table.setColumnWidth(
                i, max(24, int(round(width * scale)), self._measured_floor(i)))

    def _nudge_font(self, step: int) -> None:
        new_pt = max(_MIN_FONT_PT, min(_MAX_FONT_PT, self._font_pt + step))
        if new_pt == self._font_pt:
            return
        self._font_pt = new_pt
        self._apply_font()
        self._save_font_pt()
        self._status_lbl.setText("Text size: %dpt" % self._font_pt)

    def _reset_font(self) -> None:
        if self._font_pt == self._base_font_pt:
            return
        self._font_pt = self._base_font_pt
        self._apply_font()
        self._save_font_pt()
        self._status_lbl.setText("Text size reset to %dpt." % self._font_pt)

    def _install_zoom_shortcuts(self, widget: QWidget) -> None:
        for keys, slot in (
            (("Ctrl++", "Ctrl+="), lambda: self._nudge_font(1)),
            (("Ctrl+-",), lambda: self._nudge_font(-1)),
            # Ctrl+0 is the app-wide "tenth sound output" hotkey; a widget-level
            # Ctrl+0 as well would be an ambiguous shortcut and neither would fire.
            (("Ctrl+Alt+0",), self._reset_font),
        ):
            for key in keys:
                shortcut = QShortcut(QKeySequence(key), widget)
                shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
                shortcut.activated.connect(slot)

    def _fit_columns(self) -> None:
        """Size every column to its widest visible value, capped."""
        self._table.resizeColumnsToContents()
        for i in range(self._table.columnCount()):
            self._table.setColumnWidth(
                i, min(self._table.columnWidth(i) + 12, _FIT_MAX_WIDTH))

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # Exposure audit (chips, findings, detail, CSV)
    # ------------------------------------------------------------------

    def _build_audit_ui(self, layout: QVBoxLayout, toolbar: QHBoxLayout) -> None:
        from PyQt6.QtWidgets import QListWidget
        self._csv_btn = QPushButton("Export CSV")
        describe_control(self._csv_btn, '_csv_btn')
        self._csv_btn.setToolTip("Save the rules currently shown as a CSV file")
        self._csv_btn.clicked.connect(self._export_csv)
        toolbar.insertWidget(toolbar.count() - 5, self._csv_btn)

        self._groups_btn = QPushButton("Rule Groups...")
        describe_control(self._groups_btn, '_groups_btn')
        self._groups_btn.setToolTip(
            "Enable or disable every rule in a named group at once "
            "(netsh's own group= selector)"
        )
        self._groups_btn.clicked.connect(self._open_groups_dialog)
        toolbar.insertWidget(toolbar.count() - 5, self._groups_btn)

        self._glance = {}
        labels = dict(fa.CHIPS)
        for key in ("all", "any_any", "prog_missing", "public"):
            tile = GlanceTile(labels[key], "info" if key == "all" else "warning",
                              tooltip=f"{labels[key]} in the current firewall snapshot. Select to filter rules.")
            tile.set_unreadable("Not read yet")
            tile.clicked.connect(lambda k=key: self._chip_buttons[k].click())
            self._glance[key] = tile
        layout.insertWidget(2, GlanceStrip(self._glance.values()))
        self._chip_bar = ChipBar((key, label, 0) for key, label in fa.CHIPS)
        self._chip_buttons = self._chip_bar.chips
        self._chip_bar.selection_changed.connect(lambda keys: self._set_chip(keys[0]) if keys else None)
        layout.insertWidget(3, self._chip_bar)

        self._profile_lbl = QLabel("")
        set_role(self._profile_lbl, "muted")
        layout.insertWidget(4, self._profile_lbl)
        self._findings = QListWidget()
        self._findings.setMaximumHeight(120)
        self._findings.setToolTip("Computed exposure findings; select one to show its rules")
        self._findings.itemSelectionChanged.connect(self._on_finding_selected)
        layout.insertWidget(5, self._findings)

        self._detail_lbl = QLabel("Select a rule to see its details.")
        self._detail_lbl.setWordWrap(True)
        self._detail_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        set_role(self._detail_lbl, "muted")
        layout.addWidget(self._detail_lbl)
        self._finding_names: set = set()

    def _extra_for(self, rule: FirewallRule) -> "fa.RuleExtra":
        key = fa.rule_key(rule)
        return self._extras_map.get(key, self._extras_map.get(key[:3], fa.RuleExtra()))

    def _set_chip(self, key: str) -> None:
        self._chip = key
        self._finding_names = set()
        self._apply_filter()

    def _on_finding_selected(self) -> None:
        items = self._findings.selectedItems()
        if not items:
            self._finding_names = set()
        else:
            finding = items[0].data(Qt.ItemDataRole.UserRole)
            self._finding_names = {n.lower() for n in finding.rule_names}
            self._detail_lbl.setText(
                "%s\n%s%s" % (finding.title, finding.detail,
                              ("\nFix: " + finding.fix) if finding.fix else ""))
        self._apply_filter()

    def _refresh_audit_view(self) -> None:
        snap = self._snap
        self._extras_map = fa.extras_index(snap.rules, snap.extras) if snap.rules else {}
        self._rule_ids_map = fa.rule_ids_index(snap.rules, snap.extras) if not snap.error else {}
        counts = fa.chip_counts(self._all_rules,
                                [self._extra_for(r) for r in self._all_rules])
        for key, label in fa.CHIPS:
            self._chip_buttons[key].set_count(counts[key])
        for key, tile in self._glance.items():
            if snap.error:
                tile.set_unreadable(snap.error)
            else:
                tile.set(counts[key], "Current firewall rules")
        if snap.error:
            self._profile_lbl.setText(snap.error + " -- findings unavailable, not 'none'.")
        else:
            self._profile_lbl.setText("   ".join(
                "%s: %s, inbound %s, outbound %s" % (
                    p.name, "on" if p.enabled else ("OFF" if p.enabled is False else "unknown"),
                    p.default_inbound or "?", p.default_outbound or "?")
                for p in snap.profiles))
        self._findings.blockSignals(True)
        self._findings.clear()
        from PyQt6.QtWidgets import QListWidgetItem
        for f in snap.findings:
            item = QListWidgetItem("[%s] %s" % (f.severity.upper(), f.title))
            item.setData(Qt.ItemDataRole.UserRole, f)
            item.setToolTip(f.detail)
            self._findings.addItem(item)
        if not snap.findings and not snap.error:
            self._findings.addItem("No exposure findings.")
        self._findings.blockSignals(False)

    def _export_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self._outer, "Export rules as CSV", "firewall_rules.csv", "CSV (*.csv)")
        if not path:
            return
        rules = self._visible_rules()
        listed_keys = fa.listed_key_counts(self._all_rules)
        ids = [fa.unique_rule_id(fa.rule_key(r), self._rule_ids_map, listed_keys) for r in rules]
        text = fa.rules_to_csv(rules, [self._extra_for(r) for r in rules], ids)
        try:
            with open(path, "w", encoding="utf-8-sig", newline="") as fh:
                fh.write(text)
            self._status_lbl.setText("Exported %d rule(s) to %s" % (len(rules), path))
        except OSError as exc:
            logger.warning("CSV export failed: %s", exc)
            QMessageBox.warning(self._outer, "Export failed", str(exc))

    def _open_groups_dialog(self) -> None:
        groups = fa.group_summary(self._snap.rules, self._snap.extras)
        if not groups:
            QMessageBox.information(
                self._outer, "No Rule Groups",
                "No rule carries a group (netsh's Grouping / registry EmbedCtxt) "
                "in the currently loaded rules. Refresh first if the list looks stale.",
            )
            return
        self._groups_dialog = _GroupsDialog(self._outer, groups, self._toggle_group)
        explain_widget(self._groups_dialog)
        self._groups_dialog.exec()

    def _toggle_group(self, group_name: str, enable: bool) -> None:
        """Change every rule in a group, verify against Windows, then refresh
        both the dialog's own table and the main rule list -- the same
        verify-by-reread discipline as every other write in this module."""
        def work(_w):
            ok, message = set_group_enabled(group_name, enable)
            rules, extras = fa.read_registry_rules(fa.resolve_indirect)
            groups = fa.group_summary(rules, extras)
            updated = next((g for g in groups if g.name == group_name), None)
            wanted = updated is not None and (
                updated.enabled == updated.total if enable else updated.enabled == 0)
            return ok and wanted, message, groups

        def on_done(result) -> None:
            ok, message, groups = result
            dlg = getattr(self, "_groups_dialog", None)
            if _widget_is_valid(dlg):
                dlg.set_groups(groups)
                dlg.report(group_name, ok, message)
            self._do_refresh()

        worker = Worker(work)
        worker.signals.result.connect(on_done)
        worker.signals.error.connect(self._on_error)
        self._workers.append(worker)
        QThreadPool.globalInstance().start(worker)

    def _do_refresh(self) -> None:
        self._set_buttons_enabled(False)
        self._progress.show()
        self._status_lbl.setText("Loading firewall rules...")

        def work(_w):
            return fetch_firewall_rules(), fa.take_snapshot()

        def on_done(result):
            rules, snap = result
            self._snap = snap
            self._on_rules_loaded(rules, fresh_snapshot=True)

        worker = Worker(work)
        worker.signals.result.connect(on_done)
        worker.signals.error.connect(self._on_error)
        self._workers.append(worker)
        QThreadPool.globalInstance().start(worker)

    def _on_rules_loaded(self, rules: List[FirewallRule], fresh_snapshot: bool = False) -> None:
        self._all_rules = rules
        self._list_stale = False
        self._refresh_audit_view()
        if not fresh_snapshot:
            # Import, Block, Open Port and Unblock reload netsh WITHOUT a
            # registry read; the IDs of the older snapshot may name other rules
            # now (an import regenerates them). Rows act by name, with its
            # warning, until the next Refresh. (A separate snapshot Worker was
            # tried: one landing after the pane was torn down crashed the
            # process, 0xC0000005, in the test suite.)
            self._rule_ids_map = {}
        self._progress.hide()
        self._set_buttons_enabled(True)
        self._apply_filter()
        self._status_lbl.setText(f"{len(rules)} firewall rule(s) loaded.")

    def _on_error(self, err: str) -> None:
        for tile in self._glance.values():
            tile.set_unreadable(err)
        self._progress.hide()
        self._set_buttons_enabled(True)
        self._status_lbl.setText(f"Error: {err}")
        self._error_banner.set_error(f"Failed to load rules: {err}")

    def _block_program(self) -> None:
        exe_path, _ = QFileDialog.getOpenFileName(
            self._outer, "Select Program to Block",
            "", "Executables (*.exe);;All Files (*)",
        )
        if not exe_path:
            return

        reply = QMessageBox.question(
            self._outer, "Confirm Block",
            f"Block outbound traffic for:\n{exe_path}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        self._progress.show()
        self._status_lbl.setText(f"Creating block rule for {Path(exe_path).stem}...")

        def work(_w):
            netsh_block_program(exe_path)
            return fetch_firewall_rules()

        worker = Worker(work)
        worker.signals.result.connect(self._on_rules_loaded)
        worker.signals.error.connect(self._on_error)
        self._workers.append(worker)
        QThreadPool.globalInstance().start(worker)

    def _open_port(self) -> None:
        port, ok = QInputDialog.getInt(
            self._outer, "Open Port",
            "Port number (1-65535):", 80, 1, 65535,
        )
        if not ok:
            return

        reply = QMessageBox.question(
            self._outer, "Confirm Open Port",
            f"Allow inbound TCP traffic on port {port}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        self._progress.show()
        self._status_lbl.setText(f"Opening port {port}...")

        def work(_w):
            netsh_open_port(port)
            return fetch_firewall_rules()

        worker = Worker(work)
        worker.signals.result.connect(self._on_rules_loaded)
        worker.signals.error.connect(self._on_error)
        self._workers.append(worker)
        QThreadPool.globalInstance().start(worker)

    def _unblock_program(self) -> None:
        exe_path, _ = QFileDialog.getOpenFileName(
            self._outer, "Select Program to Unblock",
            "", "Executables (*.exe);;All Files (*)",
        )
        if not exe_path:
            return
        self._start_unblock_scan(
            find_block_rules_for_program, exe_path, "program", Path(exe_path).name
        )

    def _unblock_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(
            self._outer, "Select Folder to Unblock"
        )
        if not folder:
            return
        self._start_unblock_scan(
            find_block_rules_in_folder, folder, "folder", folder
        )

    def _start_unblock_scan(self, finder: Callable, target: str,
                            kind: str, label: str) -> None:
        """Re-read the live rules, then ask before deleting the ones that match.

        Rules are fetched fresh rather than filtered out of self._all_rules:
        that list may be stale or never loaded, and deleting off a stale list
        is how you delete a rule the user cannot see.
        """
        self._set_buttons_enabled(False)
        self._progress.show()
        self._status_lbl.setText("Looking for block rules for %s..." % label)

        def work(_w):
            return finder(fetch_firewall_rules(), target)

        def on_found(matches: List[FirewallRule]) -> None:
            self._progress.hide()
            self._set_buttons_enabled(True)

            if not matches:
                self._status_lbl.setText("No block rules found for %s." % label)
                QMessageBox.information(
                    self._outer, "Nothing to Unblock",
                    "No Windows Firewall block rule references this %s:\n%s"
                    % (kind, target),
                )
                return

            listing = "\n".join(
                "\u2022 %s  (%s \u2192 %s)" % (r.name, r.direction, r.program)
                for r in matches[:15]
            )
            if len(matches) > 15:
                listing += "\n\u2026 and %d more" % (len(matches) - 15)
            noun = "rule" if len(matches) == 1 else "rules"

            if not confirm_destructive(
                self._outer,
                "Unblock %s" % kind.title(),
                "Remove %d firewall block %s for this %s?"
                % (len(matches), noun, kind),
                detail=listing,
            ):
                self._status_lbl.setText("Unblock cancelled.")
                return

            self._start_unblock_delete(matches, finder, target, label)

        worker = Worker(work)
        worker.signals.result.connect(on_found)
        worker.signals.error.connect(self._on_error)
        self._workers.append(worker)
        QThreadPool.globalInstance().start(worker)

    def _start_unblock_delete(self, matches: List[FirewallRule], finder: Callable,
                              target: str, label: str) -> None:
        self._set_buttons_enabled(False)
        self._progress.show()
        self._status_lbl.setText(
            "Removing %d block rule(s) for %s..." % (len(matches), label)
        )

        def work(_w):
            deleted, errors = unblock_rules(matches)
            # Ask Windows what is actually left rather than trusting netsh's
            # exit code — it reports "no rules match" as a failure and its
            # wording is localised.
            rules = fetch_firewall_rules()
            return deleted, errors, finder(rules, target), rules

        def on_done(result) -> None:
            deleted, errors, leftover, rules = result
            self._on_rules_loaded(rules)

            if leftover or errors:
                detail = "\n".join(errors[:10])
                QMessageBox.warning(
                    self._outer, "Unblock Incomplete",
                    "Removed %d rule(s), but %d block rule(s) still reference %s."
                    % (deleted, len(leftover), label)
                    + ("\n\n" + detail if detail else ""),
                )
                self._status_lbl.setText(
                    "Unblock incomplete \u2014 %d block rule(s) remain for %s."
                    % (len(leftover), label)
                )
            else:
                QMessageBox.information(
                    self._outer, "Unblocked",
                    "Removed %d firewall block rule(s) for:\n%s" % (deleted, target),
                )
                self._status_lbl.setText(
                    "Unblocked %s (%d rule(s) removed)." % (label, deleted)
                )

        worker = Worker(work)
        worker.signals.result.connect(on_done)
        worker.signals.error.connect(self._on_error)
        self._workers.append(worker)
        QThreadPool.globalInstance().start(worker)

    def _row_key(self, row: int) -> tuple:
        """`fa.rule_key` of the rule shown in `row`."""
        def text(col):
            item = self._table.item(row, col)
            return item.text() if item else ""
        return fa.rule_key(FirewallRule(name=text(0), enabled="", direction=text(2),
                                        action="", protocol=text(4), local_port=text(5),
                                        remote_port=text(6), program=text(7), profile=""))

    def _row_identity(self, row: int) -> str:
        """Direction / action / protocol / ports / program / profile of `row` --
        what tells same-named rules apart in a confirmation."""
        def text(col):
            item = self._table.item(row, col)
            return item.text() if item else ""
        rule_id = self._table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        return ("%s  %s  %s   local port %s   remote port %s\nProgram: %s\nProfiles: %s\nRule ID: %s"
                % (text(2), text(3), text(4), text(5) or "Any", text(6) or "Any",
                   text(7) or "(any)", text(8), rule_id or fa.NO_UNIQUE_ID))

    #: Set when an action was CONFIRMED but the list could not be re-read:
    #: the table then shows the state before the action, and a double-click
    #: on it would ask for the opposite of what someone means. Cleared by
    #: the next successful load.
    _list_stale = False

    def _refuse_if_stale(self) -> bool:
        if not self._list_stale:
            return False
        QMessageBox.information(
            self._outer, "Refresh First",
            "The last change was confirmed, but the rule list could not be re-read "
            "afterwards, so the table may show rules as they were before it.\n\n"
            "Press Refresh before changing another rule.")
        return True

    def _confirmed_but_stale(self, done: str) -> None:
        self._list_stale = True
        self._status_lbl.setText(
            f"{done} The rule list could not be re-read -- the table is out of date; "
            f"press Refresh.")
        QMessageBox.warning(
            self._outer, "Rule List Out of Date",
            f"{done}\n\nThe rule list could not be re-read afterwards, so the table "
            f"still shows the rules as they were before. Press Refresh before "
            f"changing another rule.")

    def _delete_rule(self) -> None:
        if self._refuse_if_stale():
            return
        name = self._get_selected_name()
        if not name:
            return

        row = self._table.selectedItems()[0].row()
        rule_id = self._table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        key = self._row_key(row)
        if not rule_id:
            QMessageBox.warning(self._outer, "Rule ID Unavailable",
                                "This row has no unique rule ID. Refresh before changing it.")
            return
        scope = f"\n\n{self._row_identity(row)}\n\nOnly this rule is deleted."
        recovery = "A restorable copy must be saved before deletion."
        reply = QMessageBox.warning(
            self._outer, "Delete Rule",
            f"Delete firewall rule:\n{name}?{scope}\n\n{recovery}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        self._progress.show()
        self._status_lbl.setText(f"Deleting rule '{name}'...")

        def work(_w):
            return act_on_rule_by_id(rule_id, key, None)

        def on_done(result):
            ok, message, rules, snap = result
            if snap is not None:
                self._snap = snap
            if rules is not None:
                self._on_rules_loaded(rules, fresh_snapshot=snap is not None)
            else:
                self._progress.hide()
                message += "\n\nThe rule list could not be re-read -- press Refresh."
            if ok and rules is None:
                done = f"Deleted rule '{name}' (confirmed)."
                if rule_id and message:
                    done += "\n\n" + message
                self._confirmed_but_stale(done)
                return
            if ok:
                self._status_lbl.setText(f"Deleted rule '{name}'.")
                if rule_id and message:
                    QMessageBox.information(self._outer, "Rule Deleted", message)
                return
            self._status_lbl.setText(f"Could not delete rule '{name}'.")
            QMessageBox.warning(
                self._outer, "Could Not Delete Rule",
                "This rule was not deleted, or the deletion could not be confirmed:\n%s\n\n%s"
                % (name, message),
            )

        worker = Worker(work)
        worker.signals.result.connect(on_done)
        worker.signals.error.connect(self._on_error)
        self._workers.append(worker)
        QThreadPool.globalInstance().start(worker)

    def _on_double_click(self, item: QTableWidgetItem) -> None:
        """Toggle enabled/disabled state on double-click."""
        if self._refuse_if_stale():
            return
        row = item.row()
        name_item = self._table.item(row, 0)
        if not name_item:
            return
        name = name_item.text()
        rule_id = name_item.data(Qt.ItemDataRole.UserRole)
        if not rule_id:
            QMessageBox.warning(self._outer, "Rule ID Unavailable",
                                "This row has no unique rule ID. Refresh before changing it.")
            return
        key = self._row_key(row)
        enabled_item = self._table.item(row, 1)
        current_state = enabled_item.text() if enabled_item else ""

        # Infer desired state: if currently True (enabled), disable; else enable
        new_state = current_state != "Yes"

        verb = "enable" if new_state else "disable"
        if rule_id:
            reply = QMessageBox.question(
                self._outer, "Change Rule",
                f"{verb.capitalize()} this rule only?\n{name}\n\n{self._row_identity(row)}",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        self._status_lbl.setText(
            f"Setting rule '{name}' to {'enabled' if new_state else 'disabled'}..."
        )

        def work(_w):
            return act_on_rule_by_id(rule_id, key, new_state)

        def on_done(result):
            ok, message, rules, snap = result
            if snap is not None:
                self._snap = snap
            if rules is not None:
                self._on_rules_loaded(rules, fresh_snapshot=snap is not None)
            else:
                message += "\n\nThe rule list could not be re-read -- press Refresh."
            if ok and rules is None:
                self._confirmed_but_stale(
                    f"Rule '{name}' is now {'enabled' if new_state else 'disabled'} "
                    f"(confirmed).")
                return
            if ok:
                self._status_lbl.setText(
                    f"Rule '{name}' is now {'enabled' if new_state else 'disabled'}."
                )
                return
            self._status_lbl.setText(f"Could not change rule '{name}'.")
            QMessageBox.warning(
                self._outer, "Could Not Change Rule",
                "This rule was not %s, or the change could not be confirmed:\n%s\n\n%s"
                % ("enabled" if new_state else "disabled", name, message),
            )

        worker = Worker(work)
        worker.signals.result.connect(on_done)
        worker.signals.error.connect(self._on_error)
        self._workers.append(worker)
        QThreadPool.globalInstance().start(worker)

    def _export_rules(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self._outer, "Export Firewall Rules",
            "rules.wfw", "Windows Firewall Rules (*.wfw)",
        )
        if not path:
            return

        self._progress.show()
        self._status_lbl.setText("Exporting rules...")

        def work(_w):
            netsh_export_rules(path)
            _require_policy_file(path)
            # The export is done; a failed re-read of the rule list must not
            # turn a good backup into an error.
            try:
                return fetch_firewall_rules(), ""
            except Exception as e:  # noqa: BLE001 -- reported next to the success
                logger.warning("firewall: exported, but the rule list could not be re-read: %s", e)
                return None, str(e)

        worker = Worker(work)
        worker.signals.error.connect(self._on_error)

        def on_export_result(result):
            rules, reread_error = result
            # Announced only now: before, "Export Complete" showed before the
            # export had even started, so a failed one looked like a backup.
            self._progress.hide()
            if rules is not None:
                self._on_rules_loaded(rules)
                self._status_lbl.setText(f"Rules exported successfully ({len(rules)} rules loaded).")
            else:
                self._status_lbl.setText("Rules exported; the rule list could not be re-read: "
                                         + reread_error)
            QMessageBox.information(
                self._outer, "Export Complete",
                f"Firewall policy exported to:\n{path}",
            )

        worker.signals.result.connect(on_export_result)
        self._workers.append(worker)
        QThreadPool.globalInstance().start(worker)

    def _import_rules(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self._outer, "Import Firewall Rules",
            "", "Windows Firewall Rules (*.wfw);;All Files (*)",
        )
        if not path:
            return

        backup = _policy_backup_path()
        reply = QMessageBox.question(
            self._outer, "Confirm Import",
            f"Import the firewall policy from:\n{path}\n\n"
            "This REPLACES the whole Windows Firewall policy -- every rule and every "
            "profile setting -- with the file's contents. Rules that are not in the "
            "file are removed.\n\n"
            f"The current policy is exported first, to:\n{backup}\n"
            "and nothing is imported if that backup fails. To undo, import the backup.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        self._progress.show()
        self._status_lbl.setText("Backing up the current policy, then importing...")

        def work(_w):
            os.makedirs(os.path.dirname(backup), exist_ok=True)
            netsh_export_rules(backup)
            _require_policy_file(backup)
            logger.info("firewall: current policy backed up to %s before importing %s", backup, path)
            netsh_import_rules(path)
            return fetch_firewall_rules()

        worker = Worker(work)
        worker.signals.result.connect(self._on_rules_loaded)
        worker.signals.error.connect(self._on_error)
        self._workers.append(worker)
        QThreadPool.globalInstance().start(worker)

    # ------------------------------------------------------------------
    # Filtering / table population
    # ------------------------------------------------------------------

    def _visible_rules(self) -> List[FirewallRule]:
        search = self._search_edit.text().lower()
        dir_f = self._dir_combo.currentText()
        action_f = self._action_combo.currentText()
        profile_f = self._profile_combo.currentText()

        visible = []
        for r in self._all_rules:
            extra = self._extra_for(r)
            if search and not any(search in s.lower() for s in (
                    r.name, r.program, r.local_port, r.remote_port, r.protocol,
                    extra.service, extra.package, extra.remote_ip)):
                continue
            if not fa.chip_matches(self._chip, r, extra):
                continue
            if self._finding_names and r.name.lower() not in self._finding_names:
                continue
            if dir_f != "All" and r.direction != dir_f:
                continue
            if action_f != "All" and r.action != action_f:
                continue
            if profile_f != "All" and profile_f not in r.profile:
                continue
            visible.append(r)
        return visible

    def _apply_filter(self) -> None:
        apply_table_style(self._table)
        self._table.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        visible = self._visible_rules()
        listed_keys = fa.listed_key_counts(self._all_rules)
        self._table.setSortingEnabled(False)
        self._table.setRowCount(len(visible))
        for row, rule in enumerate(visible):
            vals = [
                rule.name, rule.enabled, rule.direction, rule.action,
                rule.protocol, rule.local_port, rule.remote_port,
                rule.program, rule.profile,
            ]
            tip = (
                "%s\nProgram: %s\nProtocol: %s  Local: %s  Remote: %s\n"
                "Profile: %s" % (
                    rule.name, rule.program or "(any)", rule.protocol or "-",
                    rule.local_port or "-", rule.remote_port or "-",
                    rule.profile or "-")
            )
            for col, val in enumerate(vals):
                item = centered_item(val, sortable=(col == 0))
                if col == 0:
                    # A key netsh lists twice (e.g. a Group Policy rule beside a local
                    # one) has no single rule behind it, whatever the local store says.
                    key = fa.rule_key(rule)
                    item.setData(Qt.ItemDataRole.UserRole,
                                 fa.unique_rule_id(key, self._rule_ids_map, listed_keys))
                # Whatever the column width, the full value is one hover away.
                item.setToolTip(tip)
                # Colour coding
                if rule.action == "Allow":
                    item.setForeground(QColor(semantic("success")))
                elif rule.action == "Block":
                    item.setForeground(QColor(semantic("error")))
                if rule.enabled == "No":
                    item.setForeground(QColor(chrome("text_muted")))
                self._table.setItem(row, col, item)
                describe_cell(self._table, col, self._table.item(row, col))
        self._table.setSortingEnabled(True)

        total = len(self._all_rules)
        self._status_lbl.setText(
            f"Showing {len(visible)} / {total} rule(s)"
            + (" (filtered)" if total != len(visible) else "")
        )

    def _measured_floor(self, col: int) -> int:
        """The width column `col` needs on THIS display, measured live.

        `_COL_WIDTHS` are pixel constants measured on one machine at 9pt and
        then scaled by the point-size ratio. Scaling by point size is not the
        same thing as the text fitting: Qt's advance width for a string also
        moves with the display's DPI, the installed UI font and the Windows
        text scale. 70px held "Allow" on the CI runner and clipped it at 72px
        here — a real failure of the rule, which read as a flaky test.

        So each column is also measured against its own exemplar and its
        header, and the wider of constant-and-measurement wins. Only columns
        with something definite to fit have an exemplar: Name is deliberately
        allowed to elide (every cell carries the full value as a tooltip),
        and sizing it to its widest real value would put a 544-rule table at
        the cap on every column.
        """
        metrics = self._table.fontMetrics()
        header_metrics = self._table.horizontalHeader().fontMetrics()

        head = self._table.horizontalHeaderItem(col)
        needed = header_metrics.horizontalAdvance(head.text()) if head else 0
        exemplar = _COL_EXEMPLARS.get(col)
        if exemplar:
            needed = max(needed, metrics.horizontalAdvance(exemplar))
        return min(needed + _FIT_PADDING, _FIT_MAX_WIDTH)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _on_selection_changed(self) -> None:
        has_selection = bool(self._table.selectedItems())
        self._delete_btn.setEnabled(has_selection)
        if not has_selection:
            return
        row = self._table.selectedItems()[0].row()
        cell = lambda c: (self._table.item(row, c).text() if self._table.item(row, c) else "")  # noqa: E731
        rule = FirewallRule(cell(0), cell(1), cell(2), cell(3), cell(4),
                            cell(5), cell(6), cell(7), cell(8))
        rule_id = self._table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        self._detail_lbl.setText(fa.rule_detail(rule, self._extra_for(rule), rule_id))

    def _get_selected_name(self) -> Optional[str]:
        items = self._table.selectedItems()
        if not items:
            return None
        row = items[0].row()
        name_item = self._table.item(row, 0)
        return name_item.text() if name_item else None

    def _set_buttons_enabled(self, enabled: bool) -> None:
        self._refresh_btn.setEnabled(enabled)
        self._block_btn.setEnabled(enabled)
        self._unblock_btn.setEnabled(enabled)
        self._unblock_folder_btn.setEnabled(enabled)
        self._open_port_btn.setEnabled(enabled)
        self._export_btn.setEnabled(enabled)
        self._import_btn.setEnabled(enabled)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_start(self, app=None) -> None:
        self.app = app

    def get_refresh_interval(self) -> Optional[int]:
        return 60_000

    def refresh_data(self) -> None:
        if not hasattr(self, "_refresh_btn"):
            return
        self._do_refresh()

    def on_activate(self) -> None:
        if not getattr(self, "_loaded", False):
            self._loaded = True
            self._do_refresh()

    def on_stop(self) -> None:
        self.cancel_all_workers()

    def on_deactivate(self) -> None:
        pass
