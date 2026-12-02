"""Cleanup scanners: system category (auto-split from cleanup_scanner.py)."""
import logging
import os
import re
import glob
import string
import subprocess
import time
import psutil
from functools import lru_cache
from typing import List, Callable, Optional, Tuple

from modules.cleanup.cleanup_scanner._common import (
    ScanItem, ScanResult, get_dir_size, _make_item, _make_item_with_age,
)
from modules.cleanup.cleanup_scanner.disk_size import on_disk_size, on_disk_size_of

from modules.cleanup.cleanup_scanner import (
    drives, known_folders, virtual_disks)

logger = logging.getLogger(__name__)


def superseded_versions(root, current=None) -> list[str]:
    """Return numeric sibling versions older than the newest, keeping current."""
    versions = []
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                match = re.fullmatch(r"(?:v|app-)?(\d+(?:\.\d+)*)", entry.name)
                if match and entry.is_dir(follow_symlinks=False):
                    versions.append((tuple(map(int, match[1].split("."))), entry.path))
    except OSError:
        logger.warning("Could not enumerate app versions in %s", root, exc_info=True)
    if not versions:
        return []
    newest = max(version for version, _ in versions)
    current_name = os.path.normcase(os.path.basename(os.path.normpath(current))) if current else None
    return [path for version, path in sorted(versions)
            if version != newest and os.path.normcase(os.path.basename(path)) != current_name]


def _servicehost_current(root) -> Optional[str]:
    marker = os.path.join(root, "LatestInstall.info")
    try:
        with open(marker, encoding="utf-8-sig") as stream:
            for line in stream:
                parts = line.strip().split(maxsplit=1)
                if len(parts) == 2 and parts[0] == "LatestDSInstallRoot":
                    return parts[1].replace("\\\\", "\\")
        logger.warning("No LatestDSInstallRoot in %s; keeping newest version", marker)
    except (OSError, UnicodeError):
        logger.warning("Could not read %s; keeping newest version", marker, exc_info=True)
    return None


def _running_app_executables() -> Optional[tuple[list[str], set[str]]]:
    """Snapshot readable paths and names with unreadable executable paths."""
    executables = []
    unreadable_names = set()
    try:
        for process in psutil.process_iter(attrs=["exe", "name"]):
            try:
                executable = process.info.get("exe")
                if executable:
                    executables.append(os.path.normcase(os.path.normpath(executable)))
                elif process.info.get("name"):
                    unreadable_names.add(process.info["name"].lower())
            except (psutil.Error, OSError):
                logger.debug("Could not read process executable", exc_info=True)
    except (psutil.Error, OSError):
        logger.warning("Could not enumerate running executables", exc_info=True)
        return None
    return executables, unreadable_names


def _candidate_has_running_app(path, executables, unreadable_names) -> bool:
    """Keep candidates containing a running path or an unreadable process name."""
    prefix = os.path.normcase(os.path.normpath(path)) + os.sep
    for executable in executables:
        if executable.startswith(prefix):
            logger.info("Keeping app version %s: running executable %s", path, executable)
            return True
    if not unreadable_names:
        return False

    def log_walk_error(error):
        logger.debug("Could not enumerate app subfolder %s: %s", error.filename, error)

    for _, _, filenames in os.walk(path, onerror=log_walk_error):
        for filename in filenames:
            name = filename.lower()
            if name.endswith(".exe") and name in unreadable_names:
                logger.info("Keeping app version %s: process %s has an unreadable executable", path, name)
                return True
    return False


def _squirrel_superseded(root) -> list[str]:
    versions = []
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                match = re.fullmatch(r"app-(\d+(?:\.\d+)*)", entry.name)
                if match and entry.is_dir(follow_symlinks=False):
                    versions.append((tuple(map(int, match[1].split("."))), entry.path))
    except OSError:
        logger.warning("Could not enumerate Squirrel versions in %s", root, exc_info=True)
    if not versions:
        return []
    newest = max(version for version, _ in versions)
    return [path for version, path in sorted(versions) if version != newest]


def scan_superseded_app_versions(min_age_days: int = 0) -> ScanResult:
    """Old MathWorks ServiceHost and Squirrel versions, excluding running apps."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        return result
    candidates = []
    servicehost = os.path.join(local, "MathWorks", "ServiceHost")
    if os.path.isdir(servicehost):
        candidates.extend(superseded_versions(servicehost, _servicehost_current(servicehost)))
    try:
        with os.scandir(local) as entries:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False) and os.path.isfile(os.path.join(entry.path, "Update.exe")):
                    candidates.extend(_squirrel_superseded(entry.path))
    except OSError:
        logger.warning("Could not enumerate Squirrel app roots in %s", local, exc_info=True)
    snapshot = _running_app_executables()
    if snapshot is None:
        return result
    executables, unreadable_names = snapshot
    for path in candidates:
        if _candidate_has_running_app(path, executables, unreadable_names):
            continue
        item = _make_item(path, safety="caution", min_age_days=min_age_days)
        if item:
            item.selected = False
            item.keep_root = False
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_prefetch(min_age_days: int = 0) -> ScanResult:
    """Windows Prefetch .pf files — safe to delete, will be re-created as needed."""
    result = ScanResult()
    pf_dir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Prefetch")
    for pf in glob.glob(os.path.join(pf_dir, "*.pf")):
        item = _make_item_with_age(pf, safety="caution", min_age_days=min_age_days)
        if item:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_recycle_bin(min_age_days: int = 0) -> ScanResult:
    """Recycle Bin on all fixed drives."""
    result = ScanResult()
    for drive in string.ascii_uppercase:
        rb = f"{drive}:\\$Recycle.Bin"
        if os.path.exists(rb):
            item = _make_item(rb, safety="safe", min_age_days=min_age_days)
            if item:
                result.items.append(item)
                result.total_size += item.size
    return result

def scan_delivery_optimization(min_age_days: int = 0) -> ScanResult:
    """Delivery Optimization peer-to-peer update cache."""
    result = ScanResult()
    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    progdata = os.environ.get("ProgramData", r"C:\ProgramData")
    targets = [
        os.path.join(sysroot, "SoftwareDistribution", "DeliveryOptimization", "Cache"),
        os.path.join(sysroot, "ServiceProfiles", "NetworkService", "AppData", "Local",
                     "Microsoft", "Windows", "DeliveryOptimization", "Cache"),
        os.path.join(progdata, "Microsoft", "Windows", "DeliveryOptimization", "Cache"),
    ]
    for t in targets:
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_windows_logs(min_age_days: int = 0) -> ScanResult:
    """CBS, DISM, Windows Update, and setup log files."""
    result = ScanResult()
    root = os.environ.get("SystemRoot", r"C:\Windows")
    log_patterns = [
        (os.path.join(root, "Logs", "CBS"), "*.log"),
        (os.path.join(root, "Logs", "CBS"), "CbsPersist_*.cab"),
        (os.path.join(root, "Logs", "DISM"), "dism.log"),
        (os.path.join(root, "Logs", "MoSetup"), "*.log"),
        (root, "setupapi.*.log"),
        (root, "WindowsUpdate.log"),
    ]
    for dir_path, pattern in log_patterns:
        age = max(30, min_age_days) if pattern.endswith(".cab") else min_age_days
        for f in glob.glob(os.path.join(dir_path, pattern)):
            item = _make_item_with_age(f, safety="caution", min_age_days=age)
            if item:
                item.keep_newer_than_hours = age * 24
                result.items.append(item)
                result.total_size += item.size
    return result

def scan_windows_old(min_age_days: int = 0) -> ScanResult:
    """Windows.old folder left after an in-place upgrade (often 10-30 GB).

    safety="caution", not "safe": Microsoft does not support deleting
    this manually (it shares hardlinked files with the live OS); the
    documented removal path is Disk Cleanup / Storage Sense. Reported
    and selectable here, but QuickCleanupTab's dashboard-level "Clean
    All Safe" only sweeps safety=="safe" items, so this is never
    silently deleted by that one button anymore.
    """
    result = ScanResult()
    system_drive = os.environ.get("SystemDrive", "C:")
    path = os.path.join(system_drive + "\\", "Windows.old")
    item = _make_item(path, safety="caution", min_age_days=min_age_days)
    if item:
        result.items.append(item)
        result.total_size = item.size
    return result

def scan_app_caches(min_age_days: int = 0) -> ScanResult:
    """Common app caches: Teams, Discord, Slack, Spotify, VS Code."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    appdata = os.environ.get("APPDATA", "")
    targets = [
        os.path.join(appdata,  r"Microsoft\Teams\Cache"),
        os.path.join(appdata,  r"Microsoft\Teams\blob_storage"),
        os.path.join(appdata,  r"Microsoft\Teams\databases"),
        os.path.join(appdata,  r"Microsoft\Teams\GPUCache"),
        os.path.join(appdata,  r"discord\Cache"),
        os.path.join(appdata,  r"discord\GPUCache"),
        os.path.join(appdata,  r"Slack\Cache"),
        os.path.join(appdata,  r"Slack\GPUCache"),
        os.path.join(local,    r"Spotify\Data"),
        os.path.join(local,    r"Microsoft\VSCode\Cache"),
        os.path.join(local,    r"Microsoft\VSCode\CachedExtensionVSIXs"),
        os.path.join(local,    r"Microsoft\VSCode\CachedData"),
    ]
    for t in targets:
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_appdata_autodiscover(min_age_days: int = 0) -> ScanResult:
    """Auto-discover cache folders under %LOCALAPPDATA% and %APPDATA% (up to 3 dirs deep).
    Skips known browser paths (covered by browser_scanner) and returns only non-empty dirs.
    """
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    appdata = os.environ.get("APPDATA", "")

    _CACHE_DIR_NAMES = {
        "cache", "cache2", "cacheddata", "gpucache", "code cache",
        "blob_storage", "crashpad", "crash reports",
        "grshaderCache", "shadercache", "media cache",
        # The rest of this set was compiled from a live directory-name
        # census of %LOCALAPPDATA% (`Get-ChildItem -Recurse -Depth 3
        # -Filter '*cache*'`) rather than guessed -- every name here was
        # observed as a REAL folder on a real machine, not assumed from a
        # generic "sounds like a cache" pattern. Deliberately NOT included:
        # "Package Cache" (MSI/Burn's own installer cache -- removing it
        # can break a future repair/uninstall of an unrelated app) and
        # anything without "cache" unambiguously in its own name.
        "caches", "cachestorage", "d3dscache", "dx9cache", "dxcache",
        "dxccache", "dawncache", "dawngraphitecache", "dawnwebgpucache",
        "graphitedawncache", "fontcache", "gpupersistentcache", "oglcache",
        "vkcache", "persistentmapcache", "iecompatcache", "iecompatuacache",
        "ppbcompatcache", "ppbcompatuacache", "component_crx_cache",
        "extensions_crx_cache", "node-compile-cache", "qmlcache",
        "apicache", "webservicecache", "resourceinfocache",
        "targetedcontentcache", "optimization_guide_hint_cache_store",
        "actioncentercache", "browsercache", "browsercaches",
        "transcoded files cache", "htmlcache", "cl.cache",
        "mruservicecache",
    }
    _CACHE_DIR_NAMES = {s.lower() for s in _CACHE_DIR_NAMES}

    _BROWSER_MARKERS = {
        "bravesoftware", "google", "microsoftedge", "vivaldi", "thorium",
        "chromium", "yandex", "opera software", "mozilla", "librewolf",
        "waterfox", "moonchild productions",
    }

    seen: set = set()

    def _is_browser_path(path_lower: str) -> bool:
        return any(m in path_lower for m in _BROWSER_MARKERS)

    def _walk(root: str, depth: int) -> None:
        if depth < 0:
            return
        try:
            for entry in os.scandir(root):
                if not entry.is_dir(follow_symlinks=False):
                    continue
                if _is_browser_path(entry.path.lower()):
                    continue
                if entry.name.lower() in _CACHE_DIR_NAMES:
                    rp = os.path.realpath(entry.path)
                    if rp not in seen:
                        seen.add(rp)
                        item = _make_item(entry.path, safety="caution", min_age_days=min_age_days)
                        if item and item.size > 0:
                            item.selected = False
                            result.items.append(item)
                            result.total_size += item.size
                else:
                    _walk(entry.path, depth - 1)
        except (PermissionError, OSError):
            logger.debug("Ignored (PermissionError, OSError)", exc_info=True)

    for base in (local, appdata):
        if base and os.path.isdir(base):
            _walk(base, 2)

    result.items.sort(key=lambda x: x.size, reverse=True)
    return result

def scan_dmf_logs(min_age_days: int = 0) -> ScanResult:
    """Diagnostic Module Framework logs in Windows\\Logs\\DMF — can be large."""
    result = ScanResult()
    dmf_dir = r"C:\Windows\Logs\DMF"
    if not os.path.isdir(dmf_dir):
        return result
    for ext in ("*.log", "*.etl"):
        for f in glob.glob(os.path.join(dmf_dir, ext)):
            item = _make_item_with_age(f, safety="caution", min_age_days=min_age_days)
            if item:
                result.items.append(item)
                result.total_size += item.size
    return result

def cleanup_winsxs(progress_cb: Optional[Callable[[int, int], None]] = None) -> bool:
    """Run Dism.exe /StartComponentCleanup to reduce WinSxS superseded components.

    This operation can take 30 minutes or more.
    Returns True on success, False on failure.
    """
    try:
        proc = subprocess.Popen(
            ["Dism.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        # Poll periodically so we can report progress
        while True:
            retcode = proc.poll()
            if retcode is not None:
                break
            if progress_cb:
                progress_cb(-1, 0)  # indeterminate
            time.sleep(5)
        stdout, stderr = proc.communicate()
        if progress_cb:
            progress_cb(1, 1)
        logger.info("WinSxS cleanup finished: rc=%s", retcode)
        return retcode == 0
    except Exception as e:
        logger.error("WinSxS cleanup failed: %s", e)
        return False

#: A Store app's LocalCache is NOT a cache folder: WhatsApp, new Teams and
#: every other WebView2 app keep their browser profile there, sign-in included
#: (LocalCache\EBWebView\Default\IndexedDB, Local Storage, Network\Cookies).
#: Deleting the whole folder logged the person out of WhatsApp after every
#: Clean All Safe (2026-10-11). Only these named caches inside it are offered.
WEBVIEW_PROFILE_CACHES = ("Cache", "Code Cache", "GPUCache", "DawnCache",
                          "DawnGraphiteCache", "DawnWebGPUCache")
WEBVIEW_ROOT_CACHES = ("GrShaderCache", "ShaderCache", "GraphiteDawnCache")
LOCALCACHE_CACHE_NAMES = {"cache", "caches", "temp", "tmp"}


def _subdirs(path: str):
    try:
        return [e for e in os.scandir(path) if e.is_dir(follow_symlinks=False)]
    except FileNotFoundError:
        return []
    except OSError as exc:
        logger.warning("cannot list %s: %s", path, exc)
        return []


def store_app_cache_dirs(package_dir: str) -> List[str]:
    """The genuine cache folders inside one package's LocalCache -- never LocalCache itself."""
    local_cache = os.path.join(package_dir, "LocalCache")
    out = [e.path for e in _subdirs(local_cache) if e.name.lower() in LOCALCACHE_CACHE_NAMES]
    webview = os.path.join(local_cache, "EBWebView")
    out += [os.path.join(webview, name) for name in WEBVIEW_ROOT_CACHES]
    for profile in _subdirs(webview):
        out += [os.path.join(profile.path, name) for name in WEBVIEW_PROFILE_CACHES]
    return [path for path in out if os.path.isdir(path) and not os.path.islink(path)]


def _store_packages() -> List[str]:
    packages_dir = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Packages")
    return [e.path for e in _subdirs(packages_dir)]


def scan_store_app_caches(min_age_days: int = 0) -> ScanResult:
    """Caches inside Store apps' LocalCache (see WEBVIEW_PROFILE_CACHES). Skips items < 1 MB."""
    result = ScanResult()
    for package in _store_packages():
        for cache_path in store_app_cache_dirs(package):
            size = get_dir_size(cache_path)
            if size < 1024 * 1024:
                continue
            result.items.append(ScanItem(path=cache_path, size=size, is_dir=True, safety="safe"))
            result.total_size += size
    result.items.sort(key=lambda x: x.size, reverse=True)
    return result

def scan_recent_files(min_age_days: int = 0) -> ScanResult:
    """Recent shortcuts and jump lists, including personal Quick Access pins."""
    result = ScanResult()
    appdata = os.environ.get("APPDATA", "")
    targets = [
        os.path.join(appdata, r"Microsoft\Windows\Recent"),
        os.path.join(appdata, r"Microsoft\Windows\Recent\AutomaticDestinations"),
        os.path.join(appdata, r"Microsoft\Windows\Recent\CustomDestinations"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        for f in glob.glob(os.path.join(t, "*.lnk")):
            item = _make_item_with_age(f, safety="caution", min_age_days=min_age_days)
            if item:
                item.selected = False
                result.items.append(item)
                result.total_size += item.size
        for f in glob.glob(os.path.join(t, "*.automaticDestinations-ms")):
            item = _make_item_with_age(f, safety="caution", min_age_days=min_age_days)
            if item:
                item.selected = False
                result.items.append(item)
                result.total_size += item.size
        for f in glob.glob(os.path.join(t, "*.customDestinations-ms")):
            item = _make_item_with_age(f, safety="caution", min_age_days=min_age_days)
            if item:
                item.selected = False
                result.items.append(item)
                result.total_size += item.size
    return result

def scan_game_caches(min_age_days: int = 0) -> ScanResult:
    """Named launcher caches only; installed games and profiles are never junk."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    appdata = os.environ.get("APPDATA", "")
    targets = [os.path.join(local, "EpicGamesLauncher", "Data", "Portal", "Cache")]
    for root in (os.path.join(local, "Programs", "Steam", "htmlcache"),
                 os.path.join(local, "Steam", "htmlcache")):
        for profile in (root, os.path.join(root, "Default")):
            targets.extend(os.path.join(profile, leaf) for leaf in ("Cache", "Code Cache", "GPUCache"))
    for tail in (r"Blizzard\Battle.net\Cache", r"EA Desktop\Cache",
                 r"Electronic Arts\EA Desktop\Cache", r"Ubisoft\Connect\cache",
                 r"GOG.com\Galaxy\Cache", r"discord\Cache", r"discord\GPUCache"):
        targets.append(os.path.join(appdata, tail))
    for target in targets:
        item = _make_item(target, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            item.selected = False
            result.items.append(item)
            result.total_size += item.size
    return result


def scan_ide_caches(min_age_days: int = 0) -> ScanResult:
    """Documented JetBrains system caches and Visual Studio component caches."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    temp = os.environ.get("TEMP", "")

    # JetBrains IDEs (find all IDE folders under JetBrains)
    jb_root = os.path.join(local, r"JetBrains")
    if os.path.isdir(jb_root):
        # Only versioned IDE system folders (PyCharm2026.2, IntelliJIdea2025.3):
        # never Toolbox, whose folder holds the installed IDEs themselves.
        for ide in glob.glob(os.path.join(jb_root, "*")):
            if not re.search(r"\d{4}\.\d+$", os.path.basename(ide)):
                continue
            for sub in ("caches", "index"):
                sub_path = os.path.join(ide, sub)
                if os.path.isdir(sub_path):
                    item = _make_item(sub_path, safety="caution", min_age_days=min_age_days)
                    if item and item.size > 0:
                        item.selected = False
                        result.items.append(item)
                        result.total_size += item.size

    # Visual Studio .vs folder and component model cache
    vs_folder = os.path.join(local, r"Microsoft\VisualStudio")
    if os.path.isdir(vs_folder):
        for vs_ver in os.listdir(vs_folder):
            vs_path = os.path.join(vs_folder, vs_ver)
            if not os.path.isdir(vs_path):
                continue
            vs_items = [
                os.path.join(vs_path, "ComponentModelCache"),
            ]
            for vi in vs_items:
                if os.path.isdir(vi):
                    item = _make_item(vi, safety="caution", min_age_days=min_age_days)
                    if item and item.size > 0:
                        item.selected = False
                        result.items.append(item)
                        result.total_size += item.size
    # VS ~vs* temp files
    if temp:
        for f in glob.glob(os.path.join(temp, "~vs*")):
            item = _make_item_with_age(f, safety="caution", min_age_days=min_age_days)
            if item:
                item.selected = False
                result.items.append(item)
                result.total_size += item.size
    return result


def _spooler_stopped() -> bool:
    """Only a successful STOPPED query proves the print queue is idle."""
    try:
        proc = subprocess.run(
            ["sc", "query", "spooler"], capture_output=True, text=True,
            errors="replace", timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
        return proc.returncode == 0 and bool(re.search(r"STATE\s*:\s*1\s+STOPPED\b", proc.stdout, re.I))
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("Could not confirm Spooler is stopped: %s", exc)
        return False


def scan_print_spooler(min_age_days: int = 0) -> ScanResult:
    """Print queue files, offered only after Spooler is confirmed stopped."""
    result = ScanResult()
    if not _spooler_stopped():
        return result
    root = os.environ.get("windir", r"C:\Windows")
    item = _make_item(os.path.join(root, "System32", "spool", "PRINTERS"),
                      safety="caution", min_age_days=min_age_days)
    if item and item.size > 0:
        item.selected = False
        result.items.append(item)
        result.total_size += item.size
    return result


def scan_etl_logs(min_age_days: int = 0) -> ScanResult:
    """WindowsUpdate ETL, DeliveryOptimization ETL, and ScriptArtifacts logs."""
    result = ScanResult()
    targets = [
        (r"C:\Windows\Logs\WindowsUpdate", "*.etl"),
        (r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Logs", "*.log"),
        (r"C:\Windows\Temp\ScriptArtifacts", "*.log"),
    ]
    for dir_path, pattern in targets:
        if not os.path.isdir(dir_path):
            continue
        for f in glob.glob(os.path.join(dir_path, pattern)):
            item = _make_item_with_age(f, safety="caution", min_age_days=min_age_days)
            if item:
                result.items.append(item)
                result.total_size += item.size
    return result

def scan_maps_cache(min_age_days: int = 0) -> ScanResult:
    """Windows Maps local tile cache and TileDataLayer database."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Local\Packages\Microsoft.WindowsMaps_*\LocalState"),
        os.path.join(local, r"TileDataLayer\Database"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        try:
            size = get_dir_size(t)
            if size > 0:
                result.items.append(ScanItem(path=t, size=size, is_dir=True, safety="safe"))
                result.total_size += size
        except OSError:
            logger.debug("Ignored OSError", exc_info=True)
    return result

def scan_delivery_opt_user(min_age_days: int = 0) -> ScanResult:
    """Per-user Delivery Optimization cache (separate from system-wide)."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Microsoft\Windows\DeliveryOptimization\Cache"),
        os.path.join(local, r"Microsoft\Windows\DeliveryOptimization\Logs"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_crash_dumps_system(min_age_days: int = 0) -> ScanResult:
    """System-wide crash dumps: MEMORY.DMP, Minidump folder, LiveKernelReports."""
    result = ScanResult()
    windir = os.environ.get("windir", r"C:\Windows")
    targets = [
        os.path.join(windir, r"Minidump"),
        os.path.join(windir, r"LiveKernelReports"),
        os.path.join(windir, r"MEMORY.DMP"),
        os.path.join(windir, r"cluster.log"),
    ]
    for t in targets:
        if not os.path.exists(t):
            continue
        if os.path.isfile(t):
            item = _make_item_with_age(t, safety="caution", min_age_days=min_age_days)
        else:
            item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_bits_transfers(min_age_days: int = 0) -> ScanResult:
    """BITS (Background Intelligent Transfer Service) transfer job queue files."""
    result = ScanResult()
    targets = [
        r"C:\Windows\Tasks\BITS",
        r"C:\ProgramData\Microsoft\Windows\BITS",
        os.path.join(os.environ.get("PROGRAMDATA", ""), r"Microsoft\Windows\BITS"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_perflogs(min_age_days: int = 0) -> ScanResult:
    """Windows Performance Logs — BLG files and output from scheduled perf monitoring."""
    result = ScanResult()
    targets = [
        r"C:\PerfLogs\Admin",
        r"C:\PerfLogs\Custom",
        r"C:\PerfLogs\System",
        r"C:\Windows\System32\LogFiles\WMI\RtTracking",
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_backup_files(min_age_days: int = 0) -> ScanResult:
    """Common backup file patterns: .bak, .tmp, ~, .old left behind after updates."""
    result = ScanResult()
    windir = os.environ.get("windir", r"C:\Windows")
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(windir, r"*.bak"),
        os.path.join(windir, r"*.old"),
        os.path.join(windir, r"*.tmp"),
        os.path.join(windir, r"Installer\*.bak"),
        os.path.join(local, r"Microsoft\Windows\*.bak"),
        os.path.join(local, r"Microsoft\Windows\*.old"),
    ]
    for t in targets:
        dir_path, pattern = os.path.split(t)
        if not os.path.isdir(dir_path):
            continue
        for f in glob.glob(os.path.join(dir_path, pattern)):
            item = _make_item_with_age(f, safety="safe", min_age_days=min_age_days)
            if item:
                result.items.append(item)
                result.total_size += item.size
    # Also scan Windows\Downloaded Program Files (orphaned installs)
    dpfs = os.path.join(windir, r"Downloaded Program Files")
    item = _make_item(dpfs, safety="caution", min_age_days=min_age_days)
    if item and item.size > 0:
        result.items.append(item)
        result.total_size += item.size
    return result

def scan_install_temp(min_age_days: int = 0) -> ScanResult:
    """Windows installation temp files and $INPLACE.~BT/~TT folders."""
    result = ScanResult()
    windir = os.environ.get("windir", r"C:\Windows")
    targets = [
        os.path.join(windir, r"$inplace.trinidad"),
        os.path.join(windir, r"$WINDOWS.~BT"),
        os.path.join(windir, r"$WINDOWS.~LS"),
        os.path.join(windir, r"DownloadedInstallations"),
        os.path.join(windir, r"Panther\*-ms"),
    ]
    for t in targets:
        if not os.path.isdir(t) and not os.path.isfile(t):
            continue
        item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_search_index(min_age_days: int = 0) -> ScanResult:
    r"""Windows Search index database files and temp rebuilding data.

    The index is MACHINE-WIDE and lives under %ProgramData%, in
    `Microsoft\Search\Data\Applications\Windows` (Windows.edb and its
    logs). This scanner used to look only under %LOCALAPPDATA%, where
    nothing has lived since Windows 8, so it returned 0 items on every
    Windows 11 machine for the life of the feature — which is
    indistinguishable from "your search index is empty".

    The per-user paths are kept: a roaming profile still puts UsageEvents
    there.
    """
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    programdata = os.environ.get("ProgramData", r"C:\ProgramData")
    targets = [
        os.path.join(programdata, r"Microsoft\Search\Data\Applications\Windows"),
        os.path.join(programdata, r"Microsoft\Search\Data\Temp"),
        os.path.join(local, r"Microsoft\Search\Data\Applications"),
        os.path.join(local, r"Microsoft\Search\Data\Temp"),
        os.path.join(local, r"Microsoft\Search\Data\UsageEvents"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_diagnostic_data(min_age_days: int = 0) -> ScanResult:
    """Windows Diagnostic Data Viewer staged data and queued data files."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    progdata = os.environ.get("PROGRAMDATA", "")
    targets = [
        os.path.join(local, r"Microsoft\Windows\DiagnosticDataViewer"),
        os.path.join(progdata, r"Microsoft\Windows\DiagnosticsDataViewer"),
        os.path.join(local, r"Microsoft\Windows\Feedback\FeedbackHub"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_powershell_logs(min_age_days: int = 0) -> ScanResult:
    """PowerShell transcripts and PowerShell's own logs (audit records: caution).

    Never PSReadLine: that is the command history the Up arrow recalls, not a
    log. The old target looked in %LOCALAPPDATA%, where it does not live, so
    it found nothing -- correcting the path would have started deleting it.
    """
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    windir = os.environ.get("windir", r"C:\Windows")
    targets = [
        os.path.join(local, r"Microsoft\Windows\PowerShell\TranscriptLogs"),
        os.path.join(windir, r"System32\WindowsPowerShell\v1.0\Logs"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_group_policy_logs(min_age_days: int = 0) -> ScanResult:
    """Group Policy client-side extension logs and results."""
    result = ScanResult()
    windir = os.environ.get("windir", r"C:\Windows")
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(windir, r"Debug"),
        os.path.join(windir, r"Logs\GroupPolicy"),
        os.path.join(local, r"GroupPolicy\logs"),
        os.path.join(windir, r"System32\winevt\Logs\Microsoft-Windows-GroupPolicy%4Operational.evtx"),
    ]
    for t in targets:
        if not os.path.isfile(t):
            if not os.path.isdir(t):
                continue
        item = _make_item_with_age(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_windows_installer_cache(min_age_days: int = 0) -> ScanResult:
    """Windows Installer download cache and patch removal queue."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Microsoft\Windows\Installer"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        try:
            for entry in os.scandir(t):
                if entry.name.endswith('.msi') or entry.name.endswith('.msp'):
                    fpath = entry.path
                    try:
                        size = on_disk_size_of(fpath)
                        if min_age_days > 0:
                            mtime = os.path.getmtime(fpath)
                            if (time.time() - mtime) < min_age_days * 86400:
                                continue
                        result.items.append(ScanItem(path=fpath, size=size, is_dir=False, safety="caution"))
                        result.total_size += size
                    except OSError:
                        logger.debug("Ignored OSError", exc_info=True)
        except OSError:
            logger.debug("Ignored OSError", exc_info=True)
    return result

def scan_wmi_logs(min_age_days: int = 0) -> ScanResult:
    """WMI (Windows Management Instrumentation) logs only; the repository is a system database."""
    result = ScanResult()
    windir = os.environ.get("windir", r"C:\Windows")
    targets = [
        os.path.join(windir, r"System32\wbem\Logs"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_print_nightmare_logs(min_age_days: int = 0) -> ScanResult:
    """Print queue only, using the shared stopped-service check."""
    return scan_print_spooler(min_age_days)


def scan_msi_logs(min_age_days: int = 0) -> ScanResult:
    r"""MSI installer verbose logs in Windows\Logs\MSI and Temp."""
    result = ScanResult()
    windir = os.environ.get("windir", r"C:\Windows")
    targets = [
        os.path.join(windir, r"Logs\MSI"),
        os.path.join(windir, r"Logs\WindowsUpdate"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        for f in glob.glob(os.path.join(t, "*.log")):
            item = _make_item_with_age(f, safety="caution", min_age_days=min_age_days)
            if item:
                result.items.append(item)
                result.total_size += item.size
        for f in glob.glob(os.path.join(t, "*.etl")):
            item = _make_item_with_age(f, safety="caution", min_age_days=min_age_days)
            if item:
                result.items.append(item)
                result.total_size += item.size
    return result

def scan_appx_logs(min_age_days: int = 0) -> ScanResult:
    """AppX/MSIX package installation logs and staging data."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Microsoft\Windows\AppxPackages"),
        os.path.join(local, r"Microsoft\Windows\PackageManagement"),
        os.path.join(local, r"Microsoft\Windows\RemotePackages"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_windows_defender_logs(min_age_days: int = 0) -> ScanResult:
    """Windows Defender operational logs, scan logs, and threat remediation logs."""
    result = ScanResult()
    progdata = os.environ.get("PROGRAMDATA", "")
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(progdata, r"Microsoft\Windows Defender\Logs"),
        os.path.join(progdata, r"Microsoft\Windows Defender\Support"),
        os.path.join(local, r"Microsoft\Windows Defender\Scans\History"),
        os.path.join(local, r"Microsoft\Windows Defender\Quarantine\Items"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_iso_vhd_files(min_age_days: int = 0) -> ScanResult:
    """Orphaned .iso and .vhd files in common download folders."""
    result = ScanResult()
    downloads = known_folders.known_folder("Downloads")
    if not downloads:
        return result
    targets = [os.path.join(downloads, pattern)
               for pattern in ("*.iso", "*.vhd", "*.vhdx")]
    for t in targets:
        dir_path, pattern = os.path.split(t)
        if not os.path.isdir(dir_path):
            continue
        for f in glob.glob(os.path.join(dir_path, pattern)):
            item = _make_item_with_age(f, safety="caution", min_age_days=min_age_days)
            if item:
                result.items.append(item)
                result.total_size += item.size
    return result

def scan_msp_patches(min_age_days: int = 0) -> ScanResult:
    """Only patch packages proven orphaned by the shared registry check."""
    result = scan_orphaned_installer_packages(min_age_days)
    result.items = [item for item in result.items if item.path.lower().endswith('.msp')]
    result.total_size = sum(item.size for item in result.items)
    return result


def scan_font_files_temp(min_age_days: int = 0) -> ScanResult:
    """Windows Font loader temp staging and fontinstaller temp files."""
    result = ScanResult()
    windir = os.environ.get("windir", r"C:\Windows")
    temp = os.environ.get("TEMP", "")
    targets = [
        os.path.join(windir, r"ServiceProfiles\LocalService\AppData\Local\FontDrivers"),
        os.path.join(temp, r"Font*"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_windows_optional_features(min_age_days: int = 0) -> ScanResult:
    """Optional-feature payloads belong to Windows servicing, never file deletion."""
    return ScanResult()


def scan_printer_driver_cache(min_age_days: int = 0) -> ScanResult:
    """Print queue only, using the shared stopped-service check."""
    return scan_print_spooler(min_age_days)


def scan_dns_cache(min_age_days: int = 0) -> ScanResult:
    """Flush DNS resolver cache — safe operation, no file deletion needed."""
    result = ScanResult()
    return result

def scan_old_av_quarantine(min_age_days: int = 0) -> ScanResult:
    """Old antivirus quarantine files from expired/uninstalled AV products."""
    result = ScanResult()
    progdata = os.environ.get("PROGRAMDATA", "")
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(progdata, r"Avast\ quarantine"),
        os.path.join(progdata, r"AVG\ quarantine"),
        os.path.join(progdata, r"Malwarebytes\ quarantine"),
        os.path.join(local, r"Microsoft Windows Defender\Quarantine"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_virtual_drives(min_age_days: int = 0) -> ScanResult:
    """Daemon Tools, Alcohol 120%, and WinCDEmu virtual drive images and cfg files."""
    result = ScanResult()
    appdata = os.environ.get("APPDATA", "")
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(appdata, r"DaemonBuilder\ImageCache"),
        os.path.join(appdata, r"DAEMON Tools Lite\ImageCache"),
        os.path.join(local, r"WinCDEmu"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_usb_shadow_copies(min_age_days: int = 0) -> ScanResult:
    """USB device shadow copies and ReadyBoost cache."""
    result = ScanResult()
    windir = os.environ.get("windir", r"C:\Windows")
    targets = [
        os.path.join(windir, r"System32\config\systemprofile\AppData\Local\Low\Microsoft\CryptnetUrlCache"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_sysinternals_logs(min_age_days: int = 0) -> ScanResult:
    """Sysinternals (Procmon, PsExec, etc.) log and database files."""
    result = ScanResult()
    appdata = os.environ.get("APPDATA", "")
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Sysinternals"),
        os.path.join(appdata, r"Sysinternals"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_network_debug_logs(min_age_days: int = 0) -> ScanResult:
    """Network diagnostic ETL traces and packet capture log files."""
    result = ScanResult()
    windir = os.environ.get("windir", r"C:\Windows")
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(windir, r"System32\LogFiles\Nettettl"),
        os.path.join(local, r"Microsoft\Windows\Network Diagnostics"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_powershell_modules_cache(min_age_days: int = 0) -> ScanResult:
    """Downloaded PowerShell modules. Never the PSReadLine command history
    (ConsoleHost_history.txt is user data; see scan_powershell_logs)."""
    result = ScanResult()
    appdata = os.environ.get("APPDATA", "")
    targets = [
        os.path.join(appdata, r"PowerShell\DownloadedModules"),
    ]
    for t in targets:
        if not os.path.exists(t):
            continue
        if os.path.isfile(t):
            item = _make_item_with_age(t, safety="caution", min_age_days=min_age_days)
        else:
            item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_windows_insider_logs(min_age_days: int = 0) -> ScanResult:
    """Windows Insider feedback hub diagnostic bundles and telemetry staging."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Microsoft\Windows\FeedbackHub\data"),
        os.path.join(local, r"Microsoft\Windows\FeedbackHub\Logs"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_winSxS_temp(min_age_days: int = 0) -> ScanResult:
    """Servicing owns all WinSxS contents; use DISM in System Health."""
    return ScanResult()


def scan_userprofile_temp(min_age_days: int = 0) -> ScanResult:
    r"""Per-user profile temp files scattered across AppData\Local\Temp."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    temp = os.environ.get("TEMP", "")
    targets = [
        os.path.join(local, r"Temp"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        if t == temp:
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_downloads_folder_old(min_age_days: int = 0) -> ScanResult:
    """Old files in the Downloads folder (recursive) older than min_age_days."""
    result = ScanResult()
    dl = known_folders.known_folder("Downloads")
    if not dl or not os.path.isdir(dl):
        return result
    for entry in os.scandir(dl):
        try:
            if entry.is_file():
                if min_age_days > 0:
                    mtime = os.path.getmtime(entry.path)
                    if (time.time() - mtime) < min_age_days * 86400:
                        continue
                size = on_disk_size_of(entry.path)
                result.items.append(ScanItem(path=entry.path, size=size, is_dir=False, safety="caution"))
                result.total_size += size
        except OSError:
            logger.debug("Ignored OSError", exc_info=True)
    return result

def scan_brackets_cache(min_age_days: int = 0) -> ScanResult:
    """Adobe Brackets extract folder, cache, and extension temp."""
    result = ScanResult()
    appdata = os.environ.get("APPDATA", "")
    targets = [
        os.path.join(appdata, r"Brackets\ext"),
        os.path.join(appdata, r"Brackets\cache"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_novatrons_cache(min_age_days: int = 0) -> ScanResult:
    """Nova launcher cache and extension data."""
    result = ScanResult()
    appdata = os.environ.get("APPDATA", "")
    targets = [
        os.path.join(appdata, r"Novatrons"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_windows_inbox_apps_cache(min_age_days: int = 0) -> ScanResult:
    """Inbox Windows app data (Calculator, Photos, Mail) temp and sync cache. NOT cookies/history."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Local\Microsoft\Windows\IEDebar"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_windows_insider_preview_cache(min_age_days: int = 0) -> ScanResult:
    """Windows Insider flight data, build staging, and reset packages."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    windir = os.environ.get("windir", r"C:\Windows")
    targets = [
        os.path.join(windir, r"TEMP\WindowsInsider.Upgrade"),
        os.path.join(local, r"Microsoft\Windows\WindowsInsider"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="caution", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_windows_recovery_env_cache(min_age_days: int = 0) -> ScanResult:
    """Windows Recovery Environment (WinRE) diagnostics and ReAgentc log staging."""
    result = ScanResult()
    windir = os.environ.get("windir", r"C:\Windows")
    targets = [
        os.path.join(windir, r"System32\LogFiles\SM"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_maps_offline_cache(min_age_days: int = 0) -> ScanResult:
    """Windows Maps offline map tiles and navigation history cache."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Packages\Microsoft.BingMaps*\LocalState"),
    ]
    for t in targets:
        for found in glob.glob(t):
            item = _make_item(found, safety="safe", min_age_days=min_age_days)
            if item and item.size > 0:
                result.items.append(item)
                result.total_size += item.size
    return result

def scan_delivery_optimization_do(min_age_days: int = 0) -> ScanResult:
    """Delivery Optimization download session state and blob container cache."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    progdata = os.environ.get("PROGRAMDATA", "")
    targets = [
        os.path.join(local, r"Microsoft\Windows\DeliveryOptimization\Cache"),
        os.path.join(local, r"Microsoft\Windows\DeliveryOptimization\Logs"),
        os.path.join(progdata, r"Microsoft\Windows\DeliveryOptimization\Cache"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_windows_reliability_logs(min_age_days: int = 0) -> ScanResult:
    """Windows Reliability Monitor data and problem step recorder logs."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Microsoft\Windows\Reliability"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_bitlocker_logs(min_age_days: int = 0) -> ScanResult:
    """BitLocker management logs and FVE reconfiguration history."""
    result = ScanResult()
    windir = os.environ.get("windir", r"C:\Windows")
    targets = [
        os.path.join(windir, r"System32\LogFiles\BitLocker"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_windows_terminal_cache(min_age_days: int = 0) -> ScanResult:
    """Windows Terminal UWP local cache."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Packages\Microsoft.WindowsTerminal*\LocalCache"),
    ]
    import glob as _glob
    for pattern in targets:
        for t in _glob.glob(pattern):
            if not os.path.isdir(t):
                continue
            item = _make_item(t, safety="safe", min_age_days=min_age_days)
            if item and item.size > 0:
                result.items.append(item)
                result.total_size += item.size
    return result

def scan_powershell_ise_cache(min_age_days: int = 0) -> ScanResult:
    """PowerShell ISE saved scripts and IntelliSense cache."""
    result = ScanResult()
    appdata = os.environ.get("APPDATA", "")
    targets = [os.path.join(appdata, r"Microsoft\WindowsPowerShell\ISE")]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_windows_terminal_settings_cache(min_age_days: int = 0) -> ScanResult:
    """Terminal settings are personal configuration, not cache."""
    return ScanResult()


def scan_windows_printer_migration_cache(min_age_days: int = 0) -> ScanResult:
    """Print queue only, using the shared stopped-service check."""
    return scan_print_spooler(min_age_days)


def scan_ndis_cache(min_age_days: int = 0) -> ScanResult:
    """Network adapter configuration and protocol binding cache (NDIS intermediate drivers)."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Microsoft\Windows\NetworkConnections"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_triumph_cache(min_age_days: int = 0) -> ScanResult:
    """Triumph! 2 CAD cache and calculation log."""
    result = ScanResult()
    appdata = os.environ.get("APPDATA", "")
    targets = [os.path.join(appdata, r"Triumph")]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_large_files(min_age_days: int = 0, min_size_mb: int = 100) -> ScanResult:
    """Find files larger than min_size_mb across common user directories.

    Targets: Downloads, Documents, Desktop, and common app data folders --
    NOT Pictures or Videos. A real photo or home video is exactly as
    "large" as a real duplicate download; this heuristic cannot tell them
    apart, so those two folders are deliberately out of scope (see
    known_folders.FILE_SWEEP_SAFE_FOLDERS).
    Uses os.scandir() for performance — does NOT follow symlinks.
    """
    result = ScanResult()
    min_bytes = min_size_mb * 1024 * 1024
    # Use scandir for performance, walk for depth
    scan_dirs = known_folders.user_data_dirs(known_folders.FILE_SWEEP_SAFE_FOLDERS) + [
        os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("PROGRAMFILES", r"C:\Program Files"),
        os.path.join(os.environ.get("PROGRAMFILES(x86)", r"C:\Program Files (x86)"), "Steam", "steamapps", "common"),
    ]
    _scan_large_recursive(result, scan_dirs, min_bytes, min_age_days, depth=5)
    return result

def _scan_large_recursive(result: ScanResult, dirs: list, min_bytes: int, min_age_days: int, depth: int = 5):
    """Internal recursive scanner for large files."""
    if depth <= 0:
        return
    for directory in dirs:
        if not os.path.isdir(directory):
            continue
        try:
            with os.scandir(directory) as it:
                for entry in it:
                    try:
                        if entry.is_junction():
                            continue  # never follow a junction (Application Data -> itself)
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name in (".git", "node_modules", "__pycache__", ".venv", "venv"):
                                continue  # skip known huge dirs that aren't our target
                            _scan_large_recursive(result, [entry.path], min_bytes, min_age_days, depth - 1)
                        elif entry.is_file(follow_symlinks=False):
                            try:
                                size = on_disk_size(entry.path, entry.stat())
                                if size < min_bytes:
                                    continue
                                mtime = entry.stat().st_mtime
                                if min_age_days > 0 and (time.time() - mtime) < min_age_days * 86400:
                                    continue
                                result.items.append(ScanItem(
                                    path=entry.path,
                                    size=size,
                                    is_dir=False,
                                    selected=False,  # user selects which to delete
                                    safety="caution",
                                ))
                                result.total_size += size
                            except OSError:
                                logger.debug("Ignored OSError", exc_info=True)
                    except OSError:
                        logger.debug("Ignored OSError", exc_info=True)
        except OSError:
            logger.debug("Ignored OSError", exc_info=True)

def scan_duplicate_files(min_age_days: int = 0, min_size_kb: int = 100, max_depth_dirs: int = 3) -> ScanResult:
    """Find duplicate files by grouping by size then hashing.

    Phase 1: Group files by size (fast)
    Phase 2: Hash files with matching sizes (accurate)
    Only scans user directories to avoid system files -- NOT Pictures or
    Videos, since a real photo saved twice (once from a phone backup, once
    from an export) is a genuine duplicate by this heuristic's own
    definition, and deleting either copy is still deleting a real photo.
    See known_folders.FILE_SWEEP_SAFE_FOLDERS.
    """
    result = ScanResult()
    scan_dirs = known_folders.user_data_dirs(known_folders.FILE_SWEEP_SAFE_FOLDERS)
    min_bytes = min_size_kb * 1024

    # Phase 1: Group by size
    size_groups: dict[int, list[str]] = {}
    for directory in scan_dirs:
        if not os.path.isdir(directory):
            continue
        _group_by_size_recursive(directory, size_groups, min_bytes, max_depth_dirs)

    # Phase 2: Hash groups with 2+ files
    for size, paths in size_groups.items():
        if len(paths) < 2:
            continue
        hash_groups: dict[str, list[str]] = {}
        for path in paths:
            try:
                file_hash = _hash_file_fast(path)
                if file_hash:
                    hash_groups.setdefault(file_hash, []).append(path)
            except OSError:
                logger.debug("Ignored OSError", exc_info=True)

        for file_hash, dup_paths in hash_groups.items():
            if len(dup_paths) < 2:
                continue
            # Grouped by LOGICAL size (content), but what deleting a copy frees
            # is what it occupies on disk.
            try:
                copy_size = on_disk_size_of(dup_paths[0])
            except OSError:
                copy_size = size
            wasted = copy_size * (len(dup_paths) - 1)
            # Create one item per duplicate set — path is the group name
            result.items.append(ScanItem(
                path=f"[{len(dup_paths)} duplicates] {dup_paths[0]}",
                size=wasted,
                is_dir=True,
                selected=False,
                safety="caution",
            ))
            result.total_size += wasted

    return result

def _group_by_size_recursive(directory: str, size_groups: dict, min_bytes: int, depth: int):
    """Phase 1: collect files and group by size."""
    if depth <= 0:
        return
    try:
        with os.scandir(directory) as it:
            for entry in it:
                try:
                    if entry.is_junction():
                        continue  # never follow a junction (Application Data -> itself)
                    if entry.is_dir(follow_symlinks=False):
                        _group_by_size_recursive(entry.path, size_groups, min_bytes, depth - 1)
                    elif entry.is_file(follow_symlinks=False):
                        size = entry.stat().st_size
                        if size >= min_bytes:
                            size_groups.setdefault(size, []).append(entry.path)
                except OSError:
                    logger.debug("Ignored OSError", exc_info=True)
    except OSError:
        logger.debug("Ignored OSError", exc_info=True)

def _hash_file_fast(path: str, chunk_size: int = 8192) -> Optional[str]:
    """Fast hash: only hash first 64KB + last 64KB + file size for speed.

    A OneDrive Files On-Demand placeholder is skipped rather than opened:
    opening one downloads the whole file. Duplicate detection hashes every
    member of a size-collision group, so without this the scan quietly
    pulls gigabytes over the network — and now that the scanners reach the
    real (redirected) Documents and Pictures, that is where they look.
    """
    import hashlib
    if known_folders.is_cloud_placeholder(path):
        return None
    try:
        size = os.path.getsize(path)
        h = hashlib.md5()
        h.update(str(size).encode())
        with open(path, "rb") as f:
            h.update(f.read(chunk_size))
            if size > chunk_size * 2:
                f.seek(-chunk_size, 2)
                h.update(f.read(chunk_size))
        return h.hexdigest()
    except OSError:
        return None

def scan_empty_folders(min_age_days: int = 0, min_depth: int = 2, max_depth: int = 10) -> ScanResult:
    """Find completely empty directories (no files, no subdirs with content).

    Scans user directories recursively between min_depth and max_depth levels.
    """
    result = ScanResult()
    # Unrestricted (all of USER_DATA_FOLDERS, including Pictures/Videos) --
    # unlike the three scanners above, this only ever finds EMPTY
    # directories, so it carries none of their real-photo risk.
    scan_dirs = known_folders.user_data_dirs() + [
        os.environ.get("LOCALAPPDATA", ""),
    ]
    _find_empty_folders(result, scan_dirs, min_depth, max_depth)
    return result

def _find_empty_folders(result: ScanResult, dirs: list, min_depth: int, max_depth: int, current_depth: int = 0):
    """Recursively find and report empty folders."""
    if current_depth > max_depth:
        return
    for directory in dirs:
        if not os.path.isdir(directory):
            continue
        try:
            is_empty = True
            subdirs = []
            with os.scandir(directory) as it:
                for entry in it:
                    try:
                        if entry.is_junction():
                            is_empty = False  # never follow a junction (Application Data -> itself)
                        elif entry.is_dir(follow_symlinks=False):
                            subdirs.append(entry.path)
                            is_empty = False
                        elif entry.is_file(follow_symlinks=False):
                            is_empty = False
                    except OSError:
                        logger.debug("Ignored OSError", exc_info=True)
            if is_empty and current_depth >= min_depth:
                # Check if it still exists and is empty (race condition guard)
                if os.path.isdir(directory) and not any(True for _ in os.scandir(directory)):
                    size = get_dir_size(directory)
                    result.items.append(ScanItem(
                        path=directory,
                        size=size,
                        is_dir=True,
                        selected=False,
                        safety="safe",
                        keep_root=False,
                    ))
                    result.total_size += size
            for subdir in subdirs:
                _find_empty_folders(result, [subdir], min_depth, max_depth, current_depth + 1)
        except OSError:
            logger.debug("Ignored OSError", exc_info=True)

def scan_old_files(min_age_days: int = 0, min_age_months: int = 6) -> ScanResult:
    """Find files not modified in min_age_months across user directories --
    NOT Pictures or Videos. An old photo is still a photo: "not touched in
    6 months" describes most of a real photo library, not junk. See
    known_folders.FILE_SWEEP_SAFE_FOLDERS.

    Uses mtime (last modified) — Windows atime is unreliable so mtime is more practical.
    """
    result = ScanResult()
    min_age_seconds = min_age_months * 30 * 86400
    scan_dirs = known_folders.user_data_dirs(known_folders.FILE_SWEEP_SAFE_FOLDERS)
    _scan_old_recursive(result, scan_dirs, min_age_seconds, depth=4)
    return result

def _scan_old_recursive(result: ScanResult, dirs: list, min_age_seconds: float, depth: int = 4):
    """Recursively find files not modified within age threshold (uses mtime, not atime)."""
    if depth <= 0:
        return
    cutoff = time.time() - min_age_seconds
    for directory in dirs:
        if not os.path.isdir(directory):
            continue
        try:
            with os.scandir(directory) as it:
                for entry in it:
                    try:
                        if entry.is_junction():
                            continue  # never follow a junction (Application Data -> itself)
                        if entry.is_dir(follow_symlinks=False):
                            _scan_old_recursive(result, [entry.path], min_age_seconds, depth - 1)
                        elif entry.is_file(follow_symlinks=False):
                            try:
                                mtime = entry.stat().st_mtime
                                if mtime < cutoff:
                                    size = on_disk_size(entry.path, entry.stat())
                                    result.items.append(ScanItem(
                                        path=entry.path,
                                        size=size,
                                        is_dir=False,
                                        selected=False,
                                        safety="caution",
                                    ))
                                    result.total_size += size
                            except OSError:
                                logger.debug("Ignored OSError", exc_info=True)
                    except OSError:
                        logger.debug("Ignored OSError", exc_info=True)
        except OSError:
            logger.debug("Ignored OSError", exc_info=True)

def scan_windows_shell_cache(min_age_days: int = 0) -> ScanResult:
    """Windows Shell Experience Host cache."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Packages\Microsoft.Windows.ShellExperienceHost*\LocalCache"),
    ]
    import glob as _glob
    for pattern in targets:
        for t in _glob.glob(pattern):
            if not os.path.isdir(t):
                continue
            item = _make_item(t, safety="safe", min_age_days=min_age_days)
            if item and item.size > 0:
                result.items.append(item)
                result.total_size += item.size
    return result

def scan_dbg_logs(min_age_days: int = 0) -> ScanResult:
    """Debug-logged application data from various dev tools."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"dbg\Logs"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_uwp_all_apps_cache(min_age_days: int = 0) -> ScanResult:
    """Every Store app's caches (aggregate scanner) -- the cache folders, never LocalCache."""
    result = ScanResult()
    for package in _store_packages():
        for cache_dir in store_app_cache_dirs(package):
            item = _make_item(cache_dir, safety="safe", min_age_days=min_age_days)
            if item and item.size > 0:
                result.items.append(item)
                result.total_size += item.size
    return result

def scan_windows_installer_rollback(min_age_days: int = 0) -> ScanResult:
    """Installer rollback state is not disposable cache."""
    return ScanResult()


def scan_windows_app_extensions_cache(min_age_days: int = 0) -> ScanResult:
    """Windows App Extensions cache database."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Microsoft\Windows\AppExtensionDatabase"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

def scan_windows_connected_accounts_cache(min_age_days: int = 0) -> ScanResult:
    """IdentityOLTCache holds account tokens and must be preserved."""
    return ScanResult()


def scan_windows_compatibility_cache(min_age_days: int = 0) -> ScanResult:
    """Windows compatibility fixer's database cache."""
    result = ScanResult()
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [
        os.path.join(local, r"Microsoft\Windows\CompatibilityExperience"),
    ]
    for t in targets:
        if not os.path.isdir(t):
            continue
        item = _make_item(t, safety="safe", min_age_days=min_age_days)
        if item and item.size > 0:
            result.items.append(item)
            result.total_size += item.size
    return result

#: How long to wait for a service to actually reach STOPPED. A busy wuauserv
#: mid-scan takes a few seconds; past this it is not going to stop, and
#: waiting longer just makes the clean look hung.
_SERVICE_STOP_WAIT_SECS = 20

#: Win32 ERROR_SERVICE_ALREADY_RUNNING. Not a failure — the desired end state.
ERROR_SERVICE_ALREADY_RUNNING = 1056
ERROR_SERVICE_NOT_ACTIVE = 1062


def protected_app_dirs() -> List[str]:
    """Folders Cleanup must never delete from: the running app's own.

    Only meaningful in a frozen build. The folder the exe sits in is where
    it is deployed and where it writes its per-session log; the PyInstaller
    extraction directory is the runtime the process is executing from.
    Nothing in the catalog reaches either (checked against every scanner on
    a real machine, 2026-09-24), so this is the last line of defence rather
    than a fix -- a scanner added later, or a path built from a user-typed
    root, must not be able to remove the tool that is running it.
    """
    import sys

    if not getattr(sys, "frozen", False):
        return []
    found = [os.path.dirname(os.path.abspath(sys.executable))]
    bundle = getattr(sys, "_MEIPASS", "")
    if bundle:
        found.append(os.path.abspath(bundle))
    return found


def protected_system_dirs() -> List[str]:
    r"""Folders Cleanup must never delete from, whatever scanner offers them.

    `%ProgramData%\Package Cache` is where Burn bundles (the VC++
    redistributables, .NET, Visual Studio, most vendor RGB/driver suites)
    keep the setup exe their own uninstall entry RUNS. It is not a download
    cache: removing it does not mean "the next repair re-downloads", it
    means uninstall and repair stop working. Measured 2026-10-05 on a
    machine where the folder was gone: 16 uninstall entries pointed at
    missing exes. It used to be a catalog entry rated only "caution",
    which the Thorough and Aggressive presets both sweep.
    """
    from core.windows_utils import program_data
    return [os.path.join(program_data(), "Package Cache")]


#: Outlook's mailbox files: .ost is the offline copy of an Exchange/M365
#: mailbox (6.3 GB here), .pst a personal archive that may exist nowhere
#: else. The person uses Outlook and keeps both (2026-10-10). A catalog
#: entry once offered the whole Outlook folder as "safe".
OUTLOOK_DATA_EXTENSIONS = (".pst", ".ost")


def protected_user_data_dirs() -> List[str]:
    """Folders Cleanup must never delete, or delete a parent of."""
    out = [os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Outlook"),
           os.path.expandvars(r"%APPDATA%\Microsoft\Outlook")]
    documents = known_folders.known_folder("Documents")
    if documents:
        out.append(os.path.join(documents, "Outlook Files"))
    return [p for p in out if "%" not in p]


#: What a signed-in app keeps: a browser profile's IndexedDB / Local Storage
#: (WhatsApp, Teams, Slack, Discord ...), its Cookies and saved logins. A
#: folder holding any of these is never deleted, whichever scanner offered it.
SIGN_IN_DIRS = {"indexeddb", "local storage", "session storage", "blob_storage"}
SIGN_IN_FILES = {"cookies", "login data"}
#: Sign-ins kept as ordinary files, which no folder or file NAME gives away:
#: cloud CLI tokens and Windows' own account token caches. Never deleted, nor
#: any folder above them.
SIGN_IN_STORES = (r"%USERPROFILE%\.aws", r"%USERPROFILE%\.azure", r"%APPDATA%\gcloud",
                  r"%LOCALAPPDATA%\Microsoft\TokenBroker",
                  r"%LOCALAPPDATA%\Microsoft\IdentityCache",
                  r"%LOCALAPPDATA%\Microsoft\IdentityOLTCache",
                  r"%LOCALAPPDATA%\Microsoft\OneAuth")


def sign_in_stores() -> List[str]:
    expanded = (os.path.expandvars(raw) for raw in SIGN_IN_STORES)
    return [path for path in expanded if "%" not in path]


def protected_state_dirs() -> List[str]:
    r"""System databases and personal state the research audit (2026-10-21)
    found offered as junk. Never deleted, nor any folder above them.

    Installed printer drivers, the WMI repository, everything servicing owns
    under WinSxS, the COM+ database, classic Outlook's opened-attachment
    copies, Notepad++'s unsaved tabs and FileZilla's saved sites/passwords.
    """
    windir = os.environ.get("windir", r"C:\Windows")
    roots = [os.path.join(windir, tail) for tail in (
        r"System32\spool\drivers", r"System32\wbem\Repository",
        "WinSxS", "Registration")]
    for raw in (r"%APPDATA%\Notepad++\backup", r"%APPDATA%\FileZilla",
                r"%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook"):
        path = os.path.expandvars(raw)
        if "%" not in path:
            roots.append(path)
    return roots


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _inside_norm(path: str, folder: str) -> bool:
    """_is_inside for two already-normalised paths (the per-entry hot path)."""
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


_GUARD_ENV = ("windir", "APPDATA", "LOCALAPPDATA", "USERPROFILE")
_guard_cache: dict = {}


def _guard_roots() -> Tuple[Tuple[str, ...], str, str]:
    """(protected roots, Installer folder, VisualStudio folder), normalised.

    Computed once per environment rather than once per walked entry: the
    deleting walk asks for every file, and %TEMP% here is 100k entries.
    """
    key = tuple(os.environ.get(name, "") for name in _GUARD_ENV)
    found = _guard_cache.get(key)
    if found is None:
        local = os.environ.get("LOCALAPPDATA", "")
        found = (tuple(_norm(r) for r in protected_state_dirs() + sign_in_stores()),
                 _norm(_installer_cache_dir()),
                 _norm(os.path.join(local, "Microsoft", "VisualStudio")) if local else "")
        _guard_cache.clear()
        _guard_cache[key] = found
    return found


#: Folder names that are installed games or launcher state wherever they sit.
_STATE_DIR_NAMES = frozenset({"steamapps", "xboxlivedeviceinfo"})
#: Consecutive folder names that are state, not cache, at any install location.
_STATE_SEQUENCES = (("steam", "downloads"),
                    ("epic", "epicgameslauncher", "data", "manifests"),
                    ("inetcache", "content.outlook"),
                    ("service worker", "scriptcache"),
                    ("service worker", "cachestorage"))
#: The only things a Chromium-style profile under ``htmlcache`` may lose.
_HTMLCACHE_LEAVES = frozenset({"cache", "code cache", "gpucache"})


def _named_user_data(path: str, include_sign_in: bool = True) -> bool:
    """State recognised by its folder NAMES, so a custom install location
    (a Steam library on D:, a portable Epic) is guarded too. Never a guess
    from the word 'cache'."""
    norm = _norm(path)
    parts = norm.split(os.sep)
    sign_in_names = SIGN_IN_DIRS if include_sign_in else {"blob_storage"}
    if any(part in sign_in_names or part in _STATE_DIR_NAMES for part in parts):
        return True
    for seq in _STATE_SEQUENCES:
        width = len(seq)
        if any(tuple(parts[i:i + width]) == seq for i in range(len(parts) - width + 1)):
            return True
    # htmlcache itself and its Default profile are a whole browser profile
    # (Steam's web helper); only the rebuildable cache leaves may go.
    if "htmlcache" in parts:
        tail = parts[parts.index("htmlcache") + 1:]
        if not tail or (tail[0] == "default" and
                        (len(tail) == 1 or tail[1] not in _HTMLCACHE_LEAVES)):
            return True
    vs = _guard_roots()[2]
    if vs and _inside_norm(norm, vs):
        relative = norm[len(vs):].strip(os.sep).split(os.sep)
        if len(relative) >= 2 and relative[1] == "settings":
            return True
    return False


def _installer_orphan(path: str, is_dir: bool) -> bool:
    """Recheck the orphan scanner's registry evidence at deletion time: only
    a .msi/.msp directly in the Installer folder that no installed product
    references may go. Fails closed when the references cannot be read."""
    if (is_dir or _norm(os.path.dirname(_norm(path))) != _guard_roots()[1] or
            os.path.splitext(path)[1].lower() not in (".msi", ".msp")):
        return False
    referenced = _referenced_installer_packages()
    return (referenced is not None and
            os.path.normcase(os.path.normpath(path)) not in referenced)


def _state_path_protected(path: str, is_dir: bool, *, contains: bool = False,
                          resolved: Optional[str] = None, include_sign_in: bool = True) -> bool:
    """Path guards shared by the refusal check and every deleting-walk entry:
    the path as written AND as resolved (``resolved`` when the caller already
    knows it) is, or is inside -- or with ``contains``, holds -- protected state."""
    candidates = [_norm(path)]
    real = _norm(resolved if resolved is not None else _resolved(path))
    if real != candidates[0]:
        candidates.append(real)
    roots, installer, _vs = _guard_roots()
    for candidate in candidates:
        if any(_inside_norm(candidate, root) or
               (contains and is_dir and _inside_norm(root, candidate)) for root in roots):
            return True
        if _named_user_data(candidate, include_sign_in=include_sign_in):
            return True
        if _inside_norm(candidate, installer):
            if not _installer_orphan(candidate, is_dir):
                return True
        elif contains and is_dir and _inside_norm(installer, candidate):
            return True
    return False


def held_user_data(path: str, is_dir: bool, first_only: bool = False) -> Tuple[bool, bool]:
    """(holds Outlook data, holds sign-in data) -- what one walk SAW. An unreadable folder is logged; it cannot be deleted either (deleter.py lists it as denied).

    ``first_only`` stops at the first finding, for a caller that refuses either way.
    """
    inside_sign_in = _state_path_protected(path, is_dir)
    if not is_dir:
        name = os.path.basename(path).lower()
        return name.endswith(OUTLOOK_DATA_EXTENSIONS), inside_sign_in or name in SIGN_IN_FILES
    if inside_sign_in and first_only:
        return False, True
    outlook, sign_in = False, inside_sign_in

    def onerror(error):
        logger.warning("cannot check for Outlook or sign-in data in %s: %s",
                       error.filename or path, error)

    for _root, dirs, files in os.walk(path, onerror=onerror):
        lowered = [f.lower() for f in files]
        outlook = outlook or any(f.endswith(OUTLOOK_DATA_EXTENSIONS) for f in lowered)
        sign_in = (sign_in or _named_user_data(_root)
                   or any(_state_path_protected(os.path.join(_root, d), True) for d in dirs)
                   or any(f in SIGN_IN_FILES for f in lowered))
        if (outlook and sign_in) or (first_only and (outlook or sign_in)):
            break
    return outlook, sign_in


def holds_outlook_data(path: str, is_dir: bool) -> bool:
    """A .pst/.ost file, or a folder with one anywhere inside it."""
    return held_user_data(path, is_dir)[0]


def holds_sign_in_data(path: str, is_dir: bool) -> bool:
    """A browser profile's login store, or a folder with one anywhere inside it."""
    return held_user_data(path, is_dir)[1]


def _is_inside(path: str, folder: str) -> bool:
    path = os.path.normcase(os.path.abspath(path))
    folder = os.path.normcase(os.path.abspath(folder))
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


def _resolved(path: str) -> str:
    r"""Where ``path`` really leads once the junctions and symlinks on the way
    are followed, without the long-path prefix. ``path`` itself when that
    cannot be worked out (logged)."""
    from modules.cleanup.cleanup_scanner.deleter import _short
    try:
        return _short(os.path.realpath(path))
    except (OSError, ValueError) as e:
        logger.warning("cannot resolve %s, checking it as written: %s", path, e)
        return path


@lru_cache(maxsize=16)
def _resolved_temp_roots(roots: tuple) -> tuple:
    return tuple(_norm(_resolved(root)) for root in roots)


def _temp_container(item: ScanItem, resolved: Optional[str] = None) -> bool:
    """The contents-only exception belongs to these exact temp containers."""
    if not item.is_dir or not item.keep_root:
        return False
    roots = [os.environ[name] for name in ("TEMP", "TMP") if os.environ.get(name)]
    for name in ("LOCALAPPDATA", "SystemRoot"):
        if os.environ.get(name):
            roots.append(os.path.join(os.environ[name], "Temp"))
    real = _norm(resolved if resolved is not None else _resolved(item.path))
    return real in _resolved_temp_roots(tuple(roots))


def _temp_protected_subtrees(item: ScanItem, cancelled: Callable[[], bool]):
    """One cancellable walk; retain entire children that hold protected state.

    Store their ancestors too (except the selected container), so the deleting
    walk needs only set membership/parent lookups, never another recursive scan.
    Links are retained without traversing them. Unreadable branches stay intact.
    """
    root = os.path.abspath(item.path)
    root_norm, root_real = _norm(root), _resolved(root)
    protected = set()

    def retain(path):
        current = _norm(path)
        while current != root_norm and _inside_norm(current, root_norm):
            if current in protected:
                break
            protected.add(current)
            current = os.path.dirname(current)

    pending = [root]
    while pending:
        if cancelled():
            return protected, None, True
        folder = pending.pop()
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    if cancelled():
                        return protected, None, True
                    try:
                        st = entry.stat(follow_symlinks=False)
                        attrs = getattr(st, "st_file_attributes", 0)
                        link = entry.is_symlink() or entry.is_junction() or bool(attrs & 0x400)
                        is_dir = entry.is_dir(follow_symlinks=False)
                        if link:
                            retain(entry.path)
                            continue
                        resolved = root_real + entry.path[len(root):]
                        if entry.name.lower().endswith(OUTLOOK_DATA_EXTENSIONS):
                            return protected, "it is, or holds, Outlook mailbox data (.ost/.pst)", False
                        if _state_path_protected(entry.path, is_dir, resolved=resolved,
                                                 include_sign_in=False):
                            return protected, "it is, or holds, installed software, system databases or personal state", False
                        if _protected_entry(entry.path, is_dir, resolved=resolved):
                            retain(entry.path if is_dir else folder)
                        elif is_dir:
                            pending.append(entry.path)
                    except OSError as exc:
                        logger.warning("cannot check protected state in %s: %s", entry.path, exc)
                        retain(entry.path)
        except OSError as exc:
            logger.warning("cannot check protected state in %s: %s", folder, exc)
            retain(folder)
    return protected, None, False


def _refusal_reason(item: ScanItem) -> Optional[str]:
    """Why ``item`` must never be deleted, or None. Cheapest checks first; one walk at most.

    Checked against the path as written AND as resolved: a junction named
    like a cache that leads into Package Cache or a token store is that
    folder, whatever it is called (final review, 2026-10-11).
    """
    resolved = _resolved(item.path)
    paths = [item.path]
    if os.path.normcase(resolved) != os.path.normcase(item.path):
        paths.append(resolved)

    def inside(guarded_dirs):
        return any(_is_inside(path, guarded) for path in paths for guarded in guarded_dirs)

    def is_or_holds(guarded_dirs):
        return inside(guarded_dirs) or (item.is_dir and any(
            _is_inside(guarded, path) for path in paths for guarded in guarded_dirs))

    print_queue = os.path.join(os.environ.get("windir", r"C:\Windows"),
                               "System32", "spool", "PRINTERS")
    if inside((print_queue,)) and _spooler_stopped() is not True:
        return "Spooler is not confirmed stopped -- print queue left alone"
    if inside(protected_app_dirs()):
        return "it is inside this application's own folder"
    if is_or_holds(protected_system_dirs()):
        return "uninstall and repair of installed software depend on it"
    temp_container = _temp_container(item, resolved)
    if inside(sign_in_stores()) or (not temp_container and is_or_holds(sign_in_stores())):
        return "it is, or holds, a sign-in token store"
    if is_or_holds(protected_user_data_dirs()):
        return "it is, or holds, Outlook mailbox data (.ost/.pst)"
    if any(_state_path_protected(path, item.is_dir, contains=True) for path in paths):
        return "it is, or holds, installed software, system databases or personal state"
    if temp_container:
        # delete_items_report performs the single cancellable pre-walk before
        # deleting anything. All other roots keep the containing-folder refusal.
        return None
    for path in paths:
        outlook, sign_in = held_user_data(path, item.is_dir, first_only=True)
        if outlook:
            return "it is, or holds, Outlook mailbox data (.ost/.pst)"
        if sign_in:
            return "it is, or holds, an app's sign-in or site data"
    return None


class _ServiceStopped:
    def __init__(self, name):
        self.name = name
        self._stopped = False
        self._used_sc = False
        #: STOPPED was reached (or it was not running): its files may go.
        self.confirmed = False
        self.restart_error = ""

    def _stop_via_sc(self) -> None:
        import subprocess
        import time as _time
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(["sc.exe", "stop", self.name], capture_output=True, text=True,
                              timeout=15, creationflags=flags)
        out = (proc.stdout or "") + (proc.stderr or "")
        if "1062" in out:  # ERROR_SERVICE_NOT_ACTIVE
            self.confirmed = True
            return
        if proc.returncode != 0:
            logger.warning("Failed to stop service %s via sc.exe: %s", self.name, out.strip())
            return
        self._stopped = True
        self._used_sc = True
        deadline = _time.monotonic() + _SERVICE_STOP_WAIT_SECS
        while _time.monotonic() < deadline:
            q = subprocess.run(["sc.exe", "query", self.name], capture_output=True, text=True,
                               timeout=10, creationflags=flags)
            if "STOPPED" in (q.stdout or ""):
                self.confirmed = True
                return
            _time.sleep(0.5)
        logger.warning("Service %s did not reach STOPPED within %ss via sc.exe",
                       self.name, _SERVICE_STOP_WAIT_SECS)

    def _start_via_sc(self) -> None:
        import subprocess
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(["sc.exe", "start", self.name], capture_output=True, text=True,
                              timeout=15, creationflags=flags)
        out = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode == 0 or "1056" in out:
            return
        logger.warning("Failed to start service %s via sc.exe: %s", self.name, out.strip())
        self.restart_error = out.strip() or f"exit {proc.returncode}"

    def __enter__(self):
        try:
            import win32service
            import win32serviceutil
        except (ImportError, OSError):
            self._stop_via_sc()
            return self
        try:
            win32serviceutil.StopService(self.name)
            self._stopped = True
            # StopService only ASKS: it fires
            # ControlService(SERVICE_CONTROL_STOP) and returns the status
            # it saw, which is normally STOP_PENDING. Deleting the
            # download cache while the service is still letting go of
            # those files is the exact race this guard exists to prevent,
            # so wait for it to actually be STOPPED.
            try:
                win32serviceutil.WaitForServiceStatus(
                    self.name, win32service.SERVICE_STOPPED, _SERVICE_STOP_WAIT_SECS)
                self.confirmed = True
            except Exception as e:
                # The rest of the batch is cleaned; the items the service
                # owns are not (see `confirmed`).
                logger.warning(
                    "Service %s did not reach STOPPED within %ss (%s) — "
                    "its own cache is left alone", self.name, _SERVICE_STOP_WAIT_SECS, e)
        except Exception as e:
            # wuauserv is trigger-started and is usually NOT running, so
            # StopService answers 1062 (seen 2026-10-03). Already stopped
            # is what this guard wants; and since we did not stop it, we
            # must not start it again afterwards (_stopped stays False).
            if getattr(e, "winerror", None) == ERROR_SERVICE_NOT_ACTIVE:
                logger.debug("Service %s was already stopped", self.name)
                self.confirmed = True
            else:
                logger.warning("Failed to stop service %s: %s", self.name, e)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._stopped:
            if self._used_sc:
                self._start_via_sc()
                return False
            try:
                import win32serviceutil
                win32serviceutil.StartService(self.name)
            except (ImportError, OSError):
                self._start_via_sc()
            except Exception as e:
                # wuauserv is trigger-started, so anything that touches
                # Windows Update brings it back on its own and
                # StartService answers 1056. That is the state we wanted;
                # it is not a failure worth a warning.
                if getattr(e, "winerror", None) == ERROR_SERVICE_ALREADY_RUNNING:
                    logger.debug("Service %s was already running again", self.name)
                else:
                    logger.warning("Failed to start service %s: %s", self.name, e)
                    self.restart_error = str(e)
        return False  # do not suppress exceptions


def _protected_entry(path: str, is_dir: bool, resolved: Optional[str] = None) -> bool:
    """An entry the deleting walk must leave, whatever the checking walk saw.

    ``resolved`` is where the entry really leads, when the caller knows it
    without asking the file system (see ``_skip_for``)."""
    name = os.path.basename(path).lower()
    if _state_path_protected(path, is_dir, resolved=resolved):
        return True
    if is_dir:
        return name in SIGN_IN_DIRS
    return name.endswith(OUTLOOK_DATA_EXTENSIONS) or name in SIGN_IN_FILES


def _unreadable(item: ScanItem):
    """False when the item is absent (skip it quietly), None when it is there to
    delete, else a DeleteReport listing it as denied -- an lstat that was
    REFUSED is not "absent", and os.path.lexists cannot tell the two apart."""
    from modules.cleanup.cleanup_scanner.deleter import DeleteReport
    try:
        os.lstat(item.path)
        return None
    except FileNotFoundError:
        return False
    except OSError as e:
        logger.warning("cannot read %s, leaving it: %s", item.path, e)
        return DeleteReport(denied=[item.path])


def _gone(path: str) -> bool:
    return not os.path.lexists(path)


def delete_items_report(items: List[ScanItem],
                        on_progress: Optional[Callable[[int, int], None]] = None,
                        stop_wuauserv: bool = False,
                        cancelled: Callable[[], bool] = lambda: False):
    """Delete the selected items. Returns (DeleteReport, [(path, refusal reason)], [(path, its own DeleteReport)]).

    ``cancelled`` is polled between items and between files; a cancelled run
    still records what it had measured so far, flagged ``cancelled``.
    """
    from modules.cleanup.cleanup_scanner.deleter import DeleteReport, delete_path
    from modules.cleanup.cleanup_scanner.exclusions import is_excluded, list_exclusions

    # filter_items() only drops an item that IS, or is inside, an exclusion; an
    # item that CONTAINS one (%TEMP% while %TEMP%\keep is excluded) still
    # reached the walk and took the excluded folder with it. The walk checks
    # every entry against the exclusions read at delete time.
    exclusions = list_exclusions()
    # The refusal check covers an item INSIDE the app's own folders; a
    # selected PARENT (%TEMP%, holding the running portable's _MEI runtime)
    # reached them through the walk. Files older than the temp age floor --
    # an app left open over a day -- were deletable there.
    own_dirs = protected_app_dirs()

    def _skip_for(item: ScanItem, protected_subtrees: set):
        # The walk never follows a link, so below the root an entry resolves
        # to the root's resolved path plus the same tail: one realpath per
        # item, not one per file (~90 us each, measured; %TEMP% is 100k).
        root = os.path.abspath(item.path)
        root_norm = os.path.normcase(root)
        root_real = _resolved(root)

        def _skip(path: str, is_dir: bool) -> bool:
            resolved = None
            if _inside_norm(os.path.normcase(path), root_norm):
                resolved = root_real + path[len(root):]
            if _protected_entry(path, is_dir, resolved=resolved):
                return "protected system, personal or sign-in data"
            if bool(own_dirs) and any(_is_inside(path, d) for d in own_dirs):
                return "this application's own folder"
            if bool(exclusions) and is_excluded(path, exclusions):
                return "excluded by the user"
            current = _norm(path)
            while current != root_norm and _inside_norm(current, root_norm):
                if current in protected_subtrees:
                    return "subtree holds protected system, personal or sign-in data"
                current = os.path.dirname(current)
            return False
        return _skip

    def _do_delete(service=None):
        report, refused, per_item = DeleteReport(), [], []
        selected = [i for i in items if i.selected]
        wu_root = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "SoftwareDistribution")
        if service is not None and not service.confirmed:
            # Deleting the cache under a running servicing stack races it.
            held = [i for i in selected if _is_inside(i.path, wu_root)]
            for i in held:
                refused.append((i.path, "the Windows Update service did not stop -- left alone"))
            selected = [i for i in selected if i not in held]
        for idx, item in enumerate(selected):
            if on_progress:
                on_progress(idx + 1, len(selected))
            if cancelled():
                report.cancelled = True
                break
            unreadable = _unreadable(item)
            if unreadable is False:
                continue
            if unreadable is not None:
                per_item.append((item.path, unreadable))
                report.merge(unreadable)
                continue
            reason = _refusal_reason(item)
            protected_subtrees = set()
            if not reason and _temp_container(item):
                protected_subtrees, reason, stopped = _temp_protected_subtrees(item, cancelled)
                if stopped:
                    report.cancelled = True
                    break
            if reason:
                logger.warning("Refusing to delete %s: %s", item.path, reason)
                refused.append((item.path, reason))
                continue
            one = delete_path(item.path, item.is_dir, keep_root=item.keep_root,
                              keep_newer_than_s=item.keep_newer_than_hours * 3600,
                              cancelled=cancelled, skip=_skip_for(item, protected_subtrees))
            per_item.append((item.path, one))
            report.merge(one)
        return report, refused, per_item

    def _finalize(report, refused, per_item):
        from modules.cleanup import cleanup_history
        from modules.cleanup.cleanup_scanner.lock_owners import owners_of
        owners = owners_of(report.locked) if report.locked else {}
        # A removed empty folder or unlinked link frees 0 bytes and is still a removal.
        cleanup_history.record_report(
            report, refused, owners=owners,
            removed=[(path, r.freed) for path, r in per_item
                     if r.files or (not r.denied and _gone(path))])
        # Every cached measurement is now about a disk that no longer looks like that.
        from modules.cleanup.cleanup_scanner import scan_cache
        scan_cache.invalidate()
        return report, refused, per_item

    if stop_wuauserv:
        service = _ServiceStopped("wuauserv")
        with service:
            report, refused, per_item = _do_delete(service)
        if service.restart_error:
            refused.append(("Windows Update service (wuauserv)",
                            f"was stopped for the cleanup and could not be started again: "
                            f"{service.restart_error}"))
        return _finalize(report, refused, per_item)
    return _finalize(*_do_delete())


def item_counts(refused, per_item) -> Tuple[int, int]:
    """(items cleaned, items refused or left with errors) from delete_items_report's lists."""
    unclean = sum(1 for _path, one in per_item if one.locked or one.denied)
    return len(per_item) - unclean, len(refused) + unclean


def delete_items(items: List[ScanItem],
                 on_progress: Optional[Callable[[int, int], None]] = None,
                 stop_wuauserv: bool = False) -> Tuple[int, int]:
    """Back-compatible: (items cleaned, items refused or left with errors)."""
    _report, refused, per_item = delete_items_report(items, on_progress, stop_wuauserv)
    return item_counts(refused, per_item)


def _enum_subkeys(handle):
    """Yield a registry key's subkey names.

    winreg has no "how many subkeys" call that is worth using here: the
    idiom is to index upward until it raises. That makes an exception the
    loop's normal terminator, which is fine — but it belongs in one place
    with one explanation, not repeated as a bare `break` that reads like a
    swallowed error.
    """
    import winreg

    index = 0
    while True:
        try:
            yield winreg.EnumKey(handle, index)
        except OSError:
            logger.debug("End of subkey enumeration at index %d", index)
            return
        index += 1


def _installer_cache_dir() -> str:
    r"""Where Windows keeps the packages it needs to repair and uninstall."""
    return os.path.join(os.environ.get("windir", r"C:\Windows"),
                        "Installer")


def _referenced_installer_packages():
    r"""Every cached .msi/.msp an installed product still points at.

    Returns None when the reference list could not be read, and that
    distinction is the whole safety property of this scanner: an empty set
    means "nothing references anything" (so everything is an orphan), while
    None means "we could not look". Reporting the second as the first
    offers the entire installer cache for deletion, which is every
    installed product's repair and uninstall data.

    The list lives under Installer\UserData\<SID>\Products\<code>, in
    InstallProperties:LocalPackage for products and Patches:LocalPackage
    for patches. Reading it needs no elevation on a normal machine, but a
    locked-down one can refuse, hence the guard.
    """
    import winreg

    root = (r"SOFTWARE\Microsoft\Windows\CurrentVersion"
            r"\Installer\UserData")
    referenced = set()
    read_anything = False

    def _local_package(key, subpath):
        try:
            with winreg.OpenKey(key, subpath) as handle:
                value, _ = winreg.QueryValueEx(handle, "LocalPackage")
        except OSError:
            return None
        return value

    try:
        userdata = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root)
    except OSError:
        logger.warning("Installer UserData not readable; reporting no orphans",
                       exc_info=True)
        return None

    with userdata:
        for sid in _enum_subkeys(userdata):
            for bucket in ("Products", "Patches"):
                try:
                    container = winreg.OpenKey(userdata, sid + "\\" + bucket)
                except OSError:
                    logger.debug("No %s under %s", bucket, sid, exc_info=True)
                    continue
                with container:
                    read_anything = True
                    for code in _enum_subkeys(container):
                        candidates = ([code + r"\InstallProperties"]
                                      if bucket == "Products" else [code])
                        for candidate in candidates:
                            package = _local_package(container, candidate)
                            if package:
                                referenced.add(os.path.normcase(
                                    os.path.normpath(package)))

    if not read_anything:
        logger.warning("Installer UserData held no readable product list; "
                       "reporting no orphans")
        return None
    return referenced


def scan_orphaned_installer_packages(min_age_days: int = 0) -> ScanResult:
    r"""Cached .msi/.msp files no installed product references any more.

    C:\Windows\Installer was 1.02 GB here and nothing covered it -- only
    its $PatchCache$ subfolder had a scanner. It cannot be swept as a
    directory: these files are what Windows uses to repair and uninstall
    everything on the machine, and deleting a referenced one leaves a
    product that can neither be repaired nor removed.

    So this is a set difference against the registry, and it fails CLOSED:
    if the reference list cannot be read, nothing is offered.
    """
    result = ScanResult()
    referenced = _referenced_installer_packages()
    if referenced is None:
        return result

    cache = _installer_cache_dir()
    if not os.path.isdir(cache):
        return result

    try:
        entries = list(os.scandir(cache))
    except OSError:
        logger.debug("Installer cache not readable", exc_info=True)
        return result

    for entry in entries:
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
            if os.path.splitext(entry.name)[1].lower() not in (".msi", ".msp"):
                continue
            if os.path.normcase(os.path.normpath(entry.path)) in referenced:
                continue
            item = _make_item_with_age(entry.path, safety="caution",
                                       min_age_days=min_age_days)
            if item:
                result.items.append(item)
                result.total_size += item.size
        except OSError:
            logger.debug("Ignored OSError", exc_info=True)
    result.items.sort(key=lambda i: i.size, reverse=True)
    return result


#: Below this, a virtual disk is not worth putting in front of anyone.
VIRTUAL_DISK_MIN_BYTES = 1024 * 1024 * 1024


def _collect_virtual_disks(min_age_days: int = 0):
    """Every large disk image on a fixed drive, as (path, size) pairs."""
    suffixes = (".vhd", ".vhdx", ".vdi", ".vmdk", ".qcow2")
    found = []
    for root in drives.fixed_drive_roots():
        for directory, dirnames, filenames in os.walk(root):
            depth = directory.rstrip(os.sep).count(os.sep)
            if depth - root.rstrip(os.sep).count(os.sep) >= 5:
                dirnames[:] = []
            dirnames[:] = [d for d in dirnames if d.lower() not in (
                "windows", "$recycle.bin", "system volume information",
                "program files", "program files (x86)", "programdata")]
            for name in filenames:
                if not name.lower().endswith(suffixes):
                    continue
                path = os.path.join(directory, name)
                try:
                    size = on_disk_size_of(path)   # a sparse WSL/VM disk frees what it allocates
                except OSError:
                    logger.debug("Could not size %s", path, exc_info=True)
                    continue
                if size >= VIRTUAL_DISK_MIN_BYTES:
                    found.append((path, size))
    found.sort(key=lambda row: row[1], reverse=True)
    return found


def scan_virtual_disk_images(min_age_days: int = 0) -> ScanResult:
    r"""Large disk images whose hypervisor IS installed here.

    Reported and never pre-selected. A virtual disk grows and does not
    shrink back on its own -- a WSL ext4.vhdx that briefly held 40 GB stays
    40 GB -- so this is real reclaimable space, but the way to reclaim it
    is to COMPACT the image. Deleting one destroys a working VM, hence
    danger.
    """
    result = ScanResult()
    for path, size in _collect_virtual_disks(min_age_days):
        if virtual_disks.is_orphaned(path):
            continue
        result.items.append(ScanItem(path=path, size=size, is_dir=False,
                                     selected=False, safety="danger"))
        result.total_size += size
    return result


def scan_orphaned_virtual_disks(min_age_days: int = 0) -> ScanResult:
    r"""Large disk images nothing on this machine can open.

    E:\VMs\Ubuntu\Ubuntu.vdi was 11.05 GB here, dated Feb 2026, with no
    HKLM\SOFTWARE\Oracle, no ~\.VirtualBox, no "~\VirtualBox VMs" and no
    VBoxManage.exe anywhere: VirtualBox had been uninstalled and left the
    disk behind. There is no VM to destroy and no tool present to compact
    it, so "compact, do not delete" -- what scan_virtual_disk_images says
    -- is exactly the wrong advice for it.

    Caution rather than danger, and still never pre-selected: nothing is
    using it, but it is somebody's disk image and only they know whether
    the contents still matter.
    """
    result = ScanResult()
    for path, size in _collect_virtual_disks(min_age_days):
        if not virtual_disks.is_orphaned(path):
            continue
        result.items.append(ScanItem(path=path, size=size, is_dir=False,
                                     selected=False, safety="caution"))
        result.total_size += size
    return result

__all__ = [
    'scan_orphaned_virtual_disks',
    'scan_superseded_app_versions',
    'scan_orphaned_installer_packages',
    'scan_virtual_disk_images',
    '_find_empty_folders',
    '_group_by_size_recursive',
    '_hash_file_fast',
    '_scan_large_recursive',
    '_scan_old_recursive',
    'cleanup_winsxs',
    'delete_items',
    'delete_items_report',
    'item_counts',
    'scan_app_caches',
    'scan_appdata_autodiscover',
    'scan_appx_logs',
    'scan_backup_files',
    'scan_bitlocker_logs',
    'scan_bits_transfers',
    'scan_brackets_cache',
    'scan_crash_dumps_system',
    'scan_dbg_logs',
    'scan_delivery_opt_user',
    'scan_delivery_optimization',
    'scan_delivery_optimization_do',
    'scan_diagnostic_data',
    'scan_dmf_logs',
    'scan_dns_cache',
    'scan_downloads_folder_old',
    'scan_duplicate_files',
    'scan_empty_folders',
    'scan_etl_logs',
    'scan_font_files_temp',
    'scan_game_caches',
    'scan_group_policy_logs',
    'scan_ide_caches',
    'scan_install_temp',
    'scan_iso_vhd_files',
    'scan_large_files',
    'scan_maps_cache',
    'scan_maps_offline_cache',
    'scan_msi_logs',
    'scan_msp_patches',
    'scan_ndis_cache',
    'scan_network_debug_logs',
    'scan_novatrons_cache',
    'scan_old_av_quarantine',
    'scan_old_files',
    'scan_perflogs',
    'scan_powershell_ise_cache',
    'scan_powershell_logs',
    'scan_powershell_modules_cache',
    'scan_prefetch',
    'scan_print_nightmare_logs',
    'scan_print_spooler',
    'scan_printer_driver_cache',
    'scan_recent_files',
    'scan_recycle_bin',
    'scan_search_index',
    'scan_store_app_caches',
    'store_app_cache_dirs',
    'holds_sign_in_data',
    'held_user_data',
    'scan_sysinternals_logs',
    'scan_triumph_cache',
    'scan_usb_shadow_copies',
    'scan_userprofile_temp',
    'scan_uwp_all_apps_cache',
    'scan_virtual_drives',
    'scan_winSxS_temp',
    'scan_windows_app_extensions_cache',
    'scan_windows_compatibility_cache',
    'scan_windows_connected_accounts_cache',
    'scan_windows_defender_logs',
    'scan_windows_inbox_apps_cache',
    'scan_windows_insider_logs',
    'scan_windows_insider_preview_cache',
    'scan_windows_installer_cache',
    'scan_windows_installer_rollback',
    'scan_windows_logs',
    'scan_windows_old',
    'scan_windows_optional_features',
    'scan_windows_printer_migration_cache',
    'scan_windows_recovery_env_cache',
    'scan_windows_reliability_logs',
    'scan_windows_shell_cache',
    'scan_windows_terminal_cache',
    'scan_windows_terminal_settings_cache',
    'scan_wmi_logs',
]
