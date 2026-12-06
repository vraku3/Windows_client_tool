# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Windows desktop optimization and diagnostics utility — a PyQt6 GUI application with 40+ plugin modules. Targets Windows 10/11 (64-bit), Python 3.12+.

## Development Commands

**Activate environment** (always needed before running or building):
```
.venv\Scripts\activate
```

**Run from source** (from project root):
```
python src/main.py
```

**Install dependencies**:
```
pip install -r requirements.txt
```

**Build — folder/onedir version** (output: `dist/WinClientTool/`):
```
pyinstaller WinClientTool.spec -y --distpath dist
```

**Build — portable onefile version** (output: `dist/WinClientTool-Portable.exe`):
```
pyinstaller WinClientTool-portable.spec -y --distpath dist
```

For a clean rebuild of the portable (e.g. after code changes), delete the cached PKG first:
```
rm -f build/WinClientTool-portable/PYZ-00.toc build/WinClientTool-portable/PKG-00.toc
pyinstaller WinClientTool-portable.spec -y --distpath dist
```
The portable spec must include `a.binaries` and `a.datas` in the EXE constructor — without these, the output is a ~3MB bootloader stub.

**After every portable build, deploy it** — this is a hard requirement, not optional cleanup:
```
cp "dist/WinClientTool-Portable.exe" "C:/Users/iorda/OneDrive/1 Personal/Aplicații/WinClientTool-Portable.exe"
```
The user runs the app day-to-day from `Aplicații/`, not from this repo's own (gitignored) `dist/`. Skipping this step leaves a stale copy running there indefinitely — do it every time, overwriting whatever's already there. Same deal for an onedir build: `cp -r "dist/WinClientTool" "C:/Users/iorda/OneDrive/1 Personal/Aplicații/WinClientTool"`. See the `build-portable` skill (`.claude/skills/build-portable/SKILL.md`), which bakes this step in.

**Keep exactly two versions in `Aplicații/Windows Client Tool Share/`** (user, 2026-10-28): the newest build in the folder root and the immediately previous iteration in `old/`. Every portable build rotates them:
```
# 1. demote the current share copy, 2. install the new build, 3. leave no third copy
cp "C:/Users/iorda/OneDrive/1 Personal/Aplicații/Windows Client Tool Share/WinClientTool-Portable.exe" \
   "C:/Users/iorda/OneDrive/1 Personal/Aplicații/Windows Client Tool Share/old/WinClientTool-Portable.exe"
cp "C:/Users/iorda/OneDrive/1 Personal/Aplicații/WinClientTool-Portable.exe" \
   "C:/Users/iorda/OneDrive/1 Personal/Aplicații/Windows Client Tool Share/WinClientTool-Portable.exe"
```
Anything older (`old/WinClientTool-Portable.exe_old`, `*-new.exe` test copies) is deleted, so the share tree holds exactly `WinClientTool-Portable.exe` + `old/WinClientTool-Portable.exe`. This is a standing instruction, not a per-build decision.

**Then prove the deployed exe actually RUNS** — also a hard requirement (user, 2026-10-20): launch
the copy in `Aplicații/` elevated, wait ~10 s, and check the process is still alive. Smart App
Control has blocked fresh unsigned builds on this PC before; pyinstaller exiting 0 proves nothing.
If it is gone, read `Microsoft-Windows-CodeIntegrity/Operational` (3077 = Smart App Control/WDAC
block) and Bitdefender's history, and report the block — never "built and deployed" alone. A first
launch of a brand-new unsigned hash can be refused and the same file allowed on a retry; say so
instead of silently declaring either outcome.

**Release** (2026-12-06): bump `src/_version.py`, commit, then push a tag
`vX.Y.Z` that matches it. `.github/workflows/release.yml` builds the portable
exe on a clean Windows runner, checks it (size, `check_frozen_scripts.py`,
`check_frozen_cleanup.py`) and attaches it plus a `.sha256` to that tag's
GitHub Release, which the in-app update check (`core/update_checker.py`,
About > Check for updates) reads. The CI exe is unsigned like the local one.
**Download and install** (About, `core/self_update.py`, portable exe only):
downloads the release exe beside the running one, refuses unless its SHA-256
matches the published `.sha256` (so v1.0.0, which has none, cannot be
self-installed) and its size matches, then a detached PowerShell helper waits
for the app to exit, keeps `<name>.previous.exe`, swaps, and checks the new exe
is alive after 10 s (retry once; Smart App Control). Otherwise it puts the old
exe back. Log: `%APPDATA%\WindowsTweaker\self_update.log`.
**Release notes** (2026-12-06): `tools/release_notes.py <tag>` groups the
commit subjects since the previous tag by their conventional prefix
(`feat`/`fix`/`perf`/maintenance/other); release.yml writes that as the release
body (an existing non-empty body is left alone), and About shows it under
"What's new in X". So write commit subjects for a reader of the app.
**Coverage** (2026-12-06): every CI shard runs under `coverage run
--parallel-mode` (`tools/ci_run_shard.py --coverage DIR`); the `coverage` job
combines them into a total + least-covered table in the job summary and an HTML
artifact. A report, never a gate.

**Syntax check** (without running):
```
python -c "import sys; sys.path.insert(0, 'src'); import main"
```

## Architecture

### App Singleton (`src/app.py`)

The `App` class owns all core services as a singleton: `event_bus`, `config`, `logger`, `backup`, `theme`, `search`, `module_registry`, `thread_pool`. Created once in `main.py`, accessed elsewhere via `App.get()`.

Two resource-path helpers handle PyInstaller's `_MEIPASS` layout:
- `_get_resource_dir()` — base directory for bundled config/ and data files; returns `sys._MEIPASS` in a onefile build, or the project root in source mode
- `_get_app_data_dir()` — `%APPDATA%/WindowsTweaker` for user-persisted config and logs

### Module Plugin System (`src/core/base_module.py`)

Every UI feature is a `BaseModule` subclass. Key lifecycle order:
1. `__init__()` — module instance created during registration
2. `module_registry.start_all()` → `on_start(app)` — called before `create_widget`; store `app` reference here only
3. `window.register_module()` → `create_widget()` — creates the QWidget; called once
4. User selects module → `on_activate()` — called every time the user navigates to the module
5. User leaves module → `on_deactivate()` — stop timers, release resources here
6. App shutdown → `on_stop()` — `cancel_all_workers()` is called automatically

**Critical**: `on_start` runs BEFORE `create_widget`. Do NOT access `_widget`, `_table`, or any UI elements in `on_start`. Only store the `app` reference.

Each module declares:
- `name`, `icon`, `description` — displayed in sidebar
- `group` — one of `ModuleGroup.OVERVIEW/DIAGNOSE/SYSTEM/MANAGE/OPTIMIZE/TOOLS/PROCESS`
- `requires_admin` — if True, module is disabled when not running elevated
- `get_search_provider()` — returns a `SearchProvider` for cross-module search
- `get_refresh_interval()` — return `Optional[int]` milliseconds (e.g. `60_000`) or `None` to disable auto-refresh

**The registry calls `get_search_providers()` (plural), not `get_search_provider()`.**
The default returns the single provider; a module speaking for several sources
overrides it. `SearchEngine.execute` filters *per provider* on
`provider.module_name`, so one provider standing in for several would have to
re-implement that filtering — hence the list.

### Main window page hosting (`MainWindow._ensure_built`)

Each module widget is hosted in a `QScrollArea` inside its permanent page, so a
pane's MINIMUM size never becomes the window's. Measured 2026-09-24: Driver
Manager's rows of buttons summed to a 3476px minimum and selecting it made the
main window 3660px wide (wider than a 2560px monitor) for every tab after; Log
Viewer (2172), TreeSize (1581) and Monitor Control (1280) did the same. A new
module needs no care about this: a pane wider than the window scrolls.

A module disabled for want of elevation never built its widget, so
`_on_module_selected` skips `on_activate()`, the refresh timer and the toolbar
actions for it -- Firewall Rules raised `AttributeError: _refresh_btn` on every
visit before that.

### Composite Modules (`src/core/composite_module.py`)

A `CompositeModule` hosts other `BaseModule`s as tabs. `Diagnose`, `Debloat`,
`Startup & Boot`, `Network Diagnostics`, `System Management` and `Scripts`
are the six (`System Management` added 2026-09-16, folding Scheduled
Tasks/Services/Windows Features into one hub — Network Diagnostics also grew
two more children that day, Shared Resources and Remote Tools; `Scripts`
added 2026-09-20 as a home for hand-rolled utility tools, File Forensics
being the first); a child stays an
ordinary module that knows nothing about being hosted, so it can be tested
alone and moved between hosts unchanged. A subclass only sets `self.children`
in `__init__` (import the children *inside* `__init__`, and add them to
`HIDDEN_IMPORTS` in `pyinstaller_common.py` — the frozen build otherwise runs
fine with the tab silently absent).

**A child that has never been hosted before can have a latent crash that
only becomes reachable once it is.** Composite hosting exercises lifecycle
calls a standalone module's own tests never triggered — the auto-refresh
timer ticking a tab that was never opened, `on_start` running against a
`_FakeApp` with `config = None` in `test_module_inventory.py`'s own generic
`test_every_composite_child_survives_a_tick_it_was_not_built_for`. Both the
System Management and Network Diagnostics folds (2026-09-16) found one real
example each this way (`ServicesModule.refresh_data()`,
`RemoteToolsModule.on_start()`), and the Scripts hub (2026-09-20) found a
third: `FileForensicsModule.__init__` never set `self._watch_cb`, only
`create_widget()` did, so `on_deactivate()` firing before the tab was ever
opened raised `AttributeError` before the widget-lifetime guard even ran —
check for this class of bug with that generic test before assuming a
re-hosted child needs no code changes at all.

Five things about it that are easy to get wrong:

- **`on_activate`/`on_deactivate` go to the visible child only**, and a tab
  change deactivates the outgoing child before activating the incoming one.
  Children stop their refresh timers in `on_deactivate`; without this a host
  with three children polls WMI three times over for the life of the app.
- **`on_stop` reaches every started child, including ones whose tab was never
  opened** — so their widgets do not exist. A teardown path that touches UI
  must guard for that. `wifi_module._stop_scan` did not, and crashed.
- **Never `removeTab`/`insertTab` to swap in a lazily built widget.** Doing it
  on the current index fires `currentChanged` and re-enters the handler that
  asked for the build. Each tab owns a permanent page whose layout the child
  widget is added into.
- **Override `wrap(tabs)` to put chrome around the tabs.** `DiagnoseModule`
  does, to keep its unified search bar and results tree above them.
- **Auto-refresh is the host's, throttled per child.** `MainWindow` reads
  `get_refresh_interval()` off the *selected* module, so the composite answers
  with the fastest rate any child wants, and `refresh_data()` ticks the visible
  child only when that child's own interval has elapsed. A composite that does
  not answer leaves every child it hosts with no timer at all — that is how six
  modules lost auto-refresh in the first pass. It also means `refresh_data()`
  can fire for a child whose widget has never been built: guard teardown and
  refresh paths that touch UI.

A child that fails `on_start`, or needs elevation it does not have, becomes a
disabled tab carrying the reason — and those are different reasons; do not
show the admin message for a crash.

### Log Reader Modules (`src/core/log_reader_module.py`)

The six diagnostic readers (Event Viewer, CBS, DISM, Windows Update,
Reliability, Crash Dumps) are `LogReaderModule` subclasses: they set
`provider_class` and implement `load_entries(worker)`, and optionally
`build_controls(toolbar, extra)`. The UI is `ui/log_pane.py`'s `LogPane` —
table, detail panel, error banner, progress, Refresh — and there is exactly
one of it. Do not hand-roll another log pane.

### Background Workers (`src/core/worker.py`)

Use the `Worker` class for all background tasks. The worker function receives a `worker` parameter and emits results via signals:

```python
def do_work(worker):
    for item in items:
        if worker.is_cancelled:  # property, NOT a method
            return
        # ... work ...
        worker.signals.progress.emit(int(progress_pct))
    return result  # returned value goes to signals.result

w = Worker(do_work)
w.signals.result.connect(self._on_done)
w.signals.error.connect(self._on_error)
self._workers.append(w)
self.app.thread_pool.start(w)
```

`worker.is_cancelled` is a `@property` (no parentheses), NOT a method. Always track workers in `self._workers`.

**Cancellation**: Use `worker.cancel()` — do NOT directly assign `worker._cancelled = True`. The `cancel()` method uses a `Lock` to safely set the flag; bypassing it risks race conditions. This applies in `_cancel_all()` methods too:

```python
from core.worker import retire

def _cancel_all(self) -> None:
    retire(self._workers)   # cancels each (Lock-safe) and empties the list SAFELY
    # NOT: for w in self._workers: w.cancel(); self._workers.clear()
```

**Never drop the last reference to a worker that is still running** (2026-10-21).
`for w ...: w.cancel(); self._workers.clear()` freed a running worker's
`WorkerSignals` when it ended while its queued `cancelled`/`finished` were still
in the event loop; delivering them ran a freed closure -- an access violation
(`category_group`, every run of `test_cleanup_final_review_ui`; intermittently
in whole-suite runs). `core.worker.retire()` holds each worker until its own
`finished` (always the last signal) has been delivered.

For WMI/COM operations use `COMWorker` (calls `pythoncom.CoInitialize()` automatically) instead of plain `Worker`.

**First-load guard pattern** — trigger data load on first `on_activate()`, not in `create_widget()`:

```python
def __init__(self):
    super().__init__()
    self._loaded = False

def on_activate(self):
    if not self._loaded:
        self._loaded = True
        self._load_data()
```

**Cross-thread widget access — CRITICAL**: Never call Qt widget methods directly from a worker thread. Marshal via a `pyqtSignal`:

```python
class _FixCard(QFrame):
    _line = pyqtSignal(str)   # class-level signal

    def _setup_ui(self):
        ...
        self._line.connect(self._output.appendPlainText)

    def _run(self):
        def append(line: str):
            self._line.emit(line)   # safe from any thread
        ...
```

### Widget Lifetime Guards

When a worker fires after its host widget has been deleted (e.g. user switched tabs), guard with `sip.isdeleted()`:

```python
try:
    import sip
    def _widget_is_valid(w):
        return not sip.isdeleted(w)
except ImportError:
    def _widget_is_valid(w):  # fallback
        return True

def set_entries(self, entries):
    if not _widget_is_valid(self._status):
        return
    # ... normal work ...
```

### DiagnoseModule — Hub Pattern (`src/modules/diagnose/diagnose_module.py`)

`DiagnoseModule` is a `CompositeModule` over the six diagnostic readers (Event
Viewer, CBS Log, DISM Log, Windows Update, Reliability, Crash Dumps). Those six
are real `LogReaderModule`s again — they are not registered as sidebar entries,
but they are imported, started, and their search providers are registered.

- Tabs are built lazily by `CompositeModule`; `LogPane.loaded` prevents re-parsing
- Diagnose adds no pane of its own. To add a diagnostic source, write a
  `LogReaderModule` and put it in `self.children` — do not build another pane
- The unified search bar lives in `wrap()`. It runs as a separate
  `_active_search: Worker`, tracked apart from `self._workers`, and `on_stop()`
  cancels it explicitly before delegating to the composite
- Crash Dumps requires admin, so unelevated it is a disabled tab (the composite
  gates it) rather than a tab that loads and shows an error banner

### TreeSize Module (`src/modules/treesize/`)

A full TreeSize Professional clone, not a simple folder-size viewer. Built from
`docs/superpowers/specs/2026-08-18-treesize-pro-design.md`, which was derived from the
installed product's bundled help and screenshots — where that spec or this code names a
ribbon tab, view, or column, the name is the product's own.

Three layers, and the boundary between them is load-bearing:

- **`scan/`** — the engine. `volume_info.py` (raw volume geometry), `ntfs_structs.py`
  (byte-level NTFS parsing), `mft_reader.py` (streams `$MFT` directly, the fast path),
  `walk_scanner.py` (`FindFirstFileExW` fallback), `filters.py`, `prune.py`,
  `scanner.py` (engine selection + orchestration).
- **`store/`** — `node_store.py` (columnar arrays; a node is an `int` index, not an
  object), `rollup.py`, `aggregates.py` (per-view sums).
- **`ui/`** — `shell.py` assembles the ribbon, tree, drive list, view tabs and status
  bar; `treemap.py` is Qt-free layout; `views/` holds Chart, Details, and the aggregate
  tables.

**No PyQt6 imports in `scan/` or `store/`.** That is what lets ~450 engine tests run
with no display and no elevation, and it is why every NTFS function takes `bytes` rather
than a handle.

**Two engines.** Elevated + whole NTFS drive → MFT reader (a full `C:` in ~20s).
Anything else → walk scanner. `get_volume_info()` returning `None` is the normal signal
to pick the walk engine, not an error.

**`size` and `alloc` are independent columns**, never derived from one another. A real
`C:` here reports 380.9 GB size against 139.9 GB allocated; the gap is sparse and
compressed files.

Gotchas that cost real debugging time, all recorded in
`.superpowers/sdd/2026-08-18-treesize-phase1-engine-store/progress.md`:

- **`$MFT` is fragmented on real volumes.** Reading `mft_offset .. +mft_valid_length` as
  one span silently loses every record past the first extent — it cost 62% of the
  volume here. Record 0's own `$DATA` run list gives the true extent map.
- **Record numbers are LOGICAL positions in the MFT data stream**, not physical offsets.
  Parent references use them, and physical offsets jump at every extent boundary.
- **Sparse and compressed attributes report their real cost in `TotalAllocated` (0x40)**,
  not `alloc_size` — NTFS emits that field for sparse too, not just compressed.
- **A torn record must skip, not raise.** The volume is read live with no snapshot, so
  records genuinely change mid-read.
- **`QModelIndex.internalId()` cannot distinguish 0 from unset**, and the scan root is
  node 0 — ids are stored as `node + 1`.
- **Sorting must never reset the model** (it collapses the tree), and the sort key lives
  on the model so folders expanded *after* a sort are ordered too.
- **Size columns sort on the number, not the formatted text**, or "9 B" lands above
  "10 GB".

`tools/treesize_scan.py` is a console harness for the engine — it prints engine, totals,
rate, bytes/node and a flag census, and **exits 2 when the scan was incomplete**.

### Log Viewer (`src/modules/log_viewer/`)

A CMTrace-style viewer for ConfigMgr and plain-text logs. Its own sidebar
module rather than a Diagnose tab: CBS and DISM point at FIXED system paths,
this opens whatever it is handed.

- **`cmtrace_parser.py`** — `<![LOG[msg]LOG]!><time= date= component= type= …>`
  records into the app's `LogEntry`. `type` 1/2/3 → Info/Warning/Error, which
  is what the colouring hangs off. Auto-detects by sniffing the head of the
  file and falls back to a best-effort plain-text parse.
- **`log_reader.py`** — byte-offset incremental reads.
- **`log_model.py`** — `QAbstractTableModel` over a capped `deque`.
- **`log_search_provider.py`** — joins the global search bar.

**No Qt in the parser or the reader**, the same split `scan/` and `store/`
keep in TreeSize, so both are testable without a display.

Gotchas, every one of which cost real debugging:

- **Every log under `C:\Windows\Logs` is UTF-8 WITH a BOM.** Decoded that is
  a leading `\ufeff`, which is invisible and is NOT matched by `\s`, so the
  leading-timestamp regex missed and the first line of every real Windows log
  came through undated. Generated test data never has a BOM; only real files
  do. `LogReader` strips it once, at the very start of the stream only.
- **A rollover is detected by the file's IDENTITY, not its size.** SCCM rolls
  the log and starts a new one under the same name; a rollover to the same
  length is invisible to a size check, and keeping the old offset means
  reading past the end forever — the view goes silent and looks like a quiet
  machine.
- **A half-written final line is held back** until its newline lands. A
  CMTrace record cut down the middle parses as nothing.
- **Undecodable trailing bytes are carried forward.** A multi-byte character
  split across two reads decodes to a replacement character that never
  repairs itself.
- **`LogModel.append` INSERTS, it does not reset.** A reset clears the view's
  selection, and while following that runs once a second — click a row to
  read it and it deselects under you. A reset is right only when the cap
  starts dropping from the front and every index shifts.
- **The 32 MB read cap is measured, not guessed.** Parsing runs ~26 MB/s, so
  that is ~1.2s for an Open where 64 MB is 2.7s; it also yields ~170k records
  against the model's 200k cap, so the two limits are matched. An 8 MB cap
  silently loaded 47,831 of a 21 MB log's 120,000 records.
- **Truncation is always stated in the status bar.** Silently showing the last
  N lines of a longer log is how someone concludes the log is clean.
- The search provider holds the model's live deque rather than copying it per
  tick, and snapshots inside `search()` instead — the global bar runs on the
  UI thread today, but `DiagnoseModule` already searches on a Worker.

`tools/logviewer_check.py` drives it against the REAL CBS/DISM/Panther logs
plus a generated ConfigMgr one, including a rollover. **The CMTrace path has
never read a genuine SCCM or Intune log** — confirmed absent: no
`C:\Windows\CCM\Logs`, `CCMSetup\Logs`, `IntuneManagementExtension\Logs` or
`ProgramData\Microsoft\ConfigMgr` on this machine, and a broad scan for the
`<![LOG[` signature across the whole drive found none outside this repo's
own synthetic test fixtures — so that check is still owed and cannot be
closed here without a real exported log from elsewhere. What COULD be
checked without one was (2026-09-22): a real parser bug where an attribute
value containing a literal `<`/`>` (`context="a<b"`) silently dropped the
ENTIRE record rather than degrading — `_RECORD`'s attrs group now matches
the known `key="value"` structure instead of "anything but angle brackets".
Also confirmed already-safe empirically rather than left assumed: non-ASCII
component/message content, attribute reordering, and NUL padding before a
record (the last one is a non-issue for `parse_cmtrace` specifically since
its regex scans the whole text via `finditer`, unlike `parse_plain`'s
bounded per-line timestamp window).

### Cleanup Module (`src/modules/cleanup/`)

**2026-10-21 research audit:** Quick Cleanup's "safe" recent-files action
deleted jump-list and Quick Access pins. Recent files and auto-discovered
caches now require manual selection, including under presets. The deleter
refuses installed games, launcher state, printer/WMI/COM+ databases, all
WinSxS contents, account stores, unsaved editor data and Chromium site data,
checking written and resolved paths and each deleting-walk entry. Installer
packages require a fresh orphan reference check. Hand-written scanners target
documented caches only; print queues require a confirmed stopped Spooler.
The research-backed catalog separates cloud logs from upload staging, rates
shaders/recovery files/diagnostics caution, fixes paths and labels, and disables
duplicate targets. Steam profiles are offered only as explicit cache leaves.
Rules the guards follow (`protected_state_dirs`, `_named_user_data`,
`_state_path_protected` in `scanners_system.py`; tests in
`tests/test_cleanup_research_*.py`):
- **Containing counts.** A folder that HOLDS protected state is refused as a
  whole, the same as one holding a sign-in store. So the whole `INetCache`
  is refused wherever classic Outlook has a `Content.Outlook` in it;
  `inetcache_ietlc` now targets `INetCache\IE` and `INetCache\Low\IE` only.
  A catalog path the guards always refuse is dead weight, and
  `test_no_enabled_catalog_path_is_one_the_deleter_always_refuses` fails on one.
- **Names guard custom locations**: any `steamapps`, `Steam\downloads`,
  `Epic...\Data\Manifests`, `XboxLiveDeviceInfo`, `blob_storage`,
  `Service Worker\ScriptCache|CacheStorage`, and `htmlcache` or
  `htmlcache\Default` except their `Cache`/`Code Cache`/`GPUCache` leaves.
- **The deleting walk resolves once per ITEM** (`_skip_for`): it never follows
  a link, so an entry leads to the root's realpath plus the same tail.
  A realpath per file cost ~90 us (~220 us with the guards then); 100k
  entries in %TEMP% made that ~20 s. The guard roots are cached per environment.
- **A correction must not widen.** PSReadLine history was offered from
  %LOCALAPPDATA%, where it does not live, so it found nothing; the history is
  now not offered at all rather than "fixed" to %APPDATA%. Path fixes that
  find MORE (JetBrains/Android Studio/Thunderbird to %LOCALAPPDATA%) were made
  only where a vendor source documents a cache.

**Scanner** (`cleanup_scanner.py`): functions take `min_age_days: int = 0` and return `ScanResult`. `ScanItem` fields: `path`, `size`, `is_dir`, `selected`, `safety` ("safe"/"caution"/"danger") — **no `name` field** (passing `name=` raises `TypeError`).

**Eleven tabs** in `cleanup_module.py`, in order: Quick Cleanup (the overview
dashboard), System Junk, Browser Caches, App & Game Caches, Windows Update,
Logs & Reports, Large Items, Dev Tools, Discover (read-only), Duplicates
(explicit Scan only), and History. Names are kept; literal ampersands use
`&&` in Qt captions and navigation uses widget identity. Three zones are
Overview, Review by area, and Tools and records. The compact header exposes
the preset clean, drive meters (warning below 15% free; critical below 5%
or 10 GB), measured session/all-time totals, Export report and Exclusions.
The elided last-clean line opens History; the redundant history dialog is gone.

**2026-10-21 redesign:** `cleanup_scanner/knowledge.py` loads runtime JSON
with what, used_for, verdict, risk, before_cleaning, regenerates, sources and
catalog_concern (462/462 catalog entries covered). Missing entries show the
catalog description and **Not yet researched**. Effective safety is the most
cautious of scanner, catalog and research. Shared rows/details and QPainter
charts use the semantic chart palette at paint time. Recommendations are
rules over measured scan/history/drive facts, never delete, and keep model
folders and live tool runtimes protected. Reports are escaped offline HTML
plus CSV, with retention limited to exact cleanup report filenames. Owner
defaults: caution/danger unticked, tab names kept, cross-tab paths labelled
and counted once in snapshot totals. DetailPane paths elide in the middle
with full-path tooltips and a small minimum; badges retain natural height,
centred vertically even on two-line rows. Widget-scoped shortcuts avoid the
main window's hotkeys; teardown cancels every new worker owner.

**Metadata follow-up (WP9/WP12):** Clean Now, Quick Cleanup category/preset
cleans, area tabs, Browser Caches and Discover expose measured freed totals,
but no per-item DeleteReport/context callback to the module. Their shared
`delete_items_report` pipeline records history internally. To populate
`record_report(categories={catalog_category: measured_bytes}, preset=..., source=...)`,
pass explicit context through the runner/browser/Discover entry points and
attribute the returned per-item reports inside that pipeline. Do not infer
category freed bytes from scanned sizes, patch a global recorder, or create
a second history entry from the module. Duplicate actions also record
internally and need explicit context at their engine boundary. Driver/Disk Cleanup tool panels also
need explicit outcome/context APIs. This follow-up requires edits outside
WP12 ownership.

- `_ScanTab(QWidget)` — reusable tab wrapping a `{fn: (label, safety)}` scanners dict (System Junk, App & Game Caches, Windows Update, Logs & Reports, Dev Tools, and inside Large Items); exposes `freed_bytes = pyqtSignal(int)` and `auto_scan()` (no-op if already scanned). Tracks **all** workers (scan + clean) in a single `self._workers: list`.
- `_BrowserCleanupTab(QWidget)` — uses `EnhancedBrowserScanner` from `browser_scanner.py`; same signal and worker pattern.
- `_LargeItemsTab(QWidget)` — a `_ScanTab` plus the DriverStore panel and the Disk Cleanup panel; its `_cancel_all()` cancels all three.
- Every tab's `freed_bytes` feeds `CleanupModule._on_freed`, which adds to "Freed this session" and writes `cleanup_history.json` (all-time) — so what they emit must be the MEASURED bytes (`run_clean_safe`'s `on_done(cleaned, problems, freed)`), never the scanned size. `CategoryGroup.freed_bytes` is forwarded through `QuickCleanupTab.freed_bytes`.
- `CleanupModule.on_activate()` refreshes `DriveSummaryBar` and calls `_quick.auto_scan()` (scans Quick Cleanup once); `QTabWidget.currentChanged` (`_on_tab_changed`) calls each tab's `auto_scan()` for lazy first-load and refreshes History. The 60 s auto-refresh rescans Quick Cleanup only, and only while it is the visible tab.

**Rules here, every one of which cost a measured defect:**

- **Duplicates** (`duplicates/`, Qt-free; `tabs/_duplicates_tab.py`, virtual
  `QTreeView`) never auto-scans or selects every member of a group. Parallel
  `scandir` skips cloud placeholders and directory reparses; physical
  `(st_dev, st_ino)` identity collapses hard-link aliases. Size -> 64 KiB
  samples -> full native SHA-256 uses cancellable 1 MiB reads and an optional
  SQLite metadata-keyed cache. Name/size/probable candidates require fresh
  exact content before removal. Similar images require manual selection,
  an additional review confirmation and fresh dHash distance checks. Every
  removal rechecks keeper/target metadata, `_refusal_reason`, `_protected_entry`
  and cloud attributes. Permanent deletion uses the measured deleter; Recycle
  Bin uses shell32 `SHFileOperationW` with `FOF_ALLOWUNDO` (never a hard-delete
  fallback). Recycle Bin and same-volume moves credit **zero** freed bytes. Audit and all-time
  totals are recorded inside the action engine even after cancellation; the
  tab emits session totals without recording them twice. TreeSize MFT is not
  reused: its rolled-up NodeStore lacks physical file identity and nanosecond
  snapshot metadata, requiring a second metadata walk. Read-only Downloads
  benchmark (2026-10-21, 4 threads, warm filesystem, 1 MiB minimum): **107 files,
  3 groups, 0 errors**, 37,686,268 bytes read in **0.0593 s total** (enumeration
  0.0492 s; sampling 0.00250 s; SHA-256 0.00746 s, aggregate **4.94 GB/s**).
  Cached repeat: **0.0503 s, 12 cache hits, zero file-data bytes read**. This is
  a small warm dataset, not a whole-drive throughput guarantee.
  `tools/duplicates_bench.py FOLDER [--cache PATH]` prints per-stage timings.

- **A cancelled Worker emits `cancelled` — never `result` or `error`.** Nothing
  was connected to it, so `on_deactivate()` (any module switch) left `_scanning`
  True and the completion counter unreachable: progress bar up, status stuck on
  "Scanning...", Scan button disabled, `_do_scan*` returning early, for the life
  of the process. `_cancel_all()` on both tabs now resets that state and clears
  `_scanned`, and a `SCAN_WATCHDOG_MS` timer (5 min, against a 35.6s worst
  measured sweep) is the backstop for any other lost completion. **Cancel also
  has to be READ**: `Worker.cancel()` only sets a flag, so the scan loop checks
  `worker.is_cancelled` between scanners or a cancelled sweep runs to completion
  anyway.
- **These tabs connect CLOSURES to worker signals, not bound methods.** Qt
  auto-disconnects a bound method when its receiver is destroyed and cannot do
  that for a closure, so a scan landing after teardown crashed the app (exit
  -1073740791, not an exception). Guard every such callback with `_alive(self)`.
  It is **`from PyQt6 import sip`, not `import sip`** — the bare form does not
  exist under PyQt6, so eight other modules in this repo have widget-lifetime
  guards that silently fall back to "always valid" and protect nothing.
- **A scan never shells out to an image-servicing tool.** `scan_winsxs_cleanup`
  ran `Dism /Online /Cleanup-Image /AnalyzeComponentStore`: 0.03s unelevated
  (DISM refuses — which is exactly how it hid), **25.03s elevated**, holding the
  Windows servicing lock, returning 0 items. That was 70% of the System Junk
  tab. `tests/test_cleanup_no_servicing_lock.py` runs every scanner with
  subprocess patched and fails if one does it again.
- **`min_age_default` tests the DIRECTORY's own mtime**, so an age floor on a
  folder hides everything inside it after any write. `package_cache` reported
  0.03 GB as 0 items until its floor came off.
- **Never build a user-data path from `expanduser("~")`.** Documents, Desktop and
  Pictures are redirected once OneDrive Backup is on: `~\Desktop` and
  `~\Pictures` DO NOT EXIST here. Use `known_folders.known_folder()`
  (`SHGetKnownFolderPath`). Fixing that took `scan_old_files` from 8 items to
  11,626 and `scan_large_files` from 56.7 GB to 178.4 GB. The trap that comes
  with it: anything that OPENS a file in those folders hydrates a Files
  On-Demand placeholder — `known_folders.is_cloud_placeholder()` answers from
  the file attributes without opening.
- **`%FIXED_DRIVES%` in a catalog path** expands to one path per fixed volume
  (`drives.py`). Only two of 537 scanners had ever looked past C:, and they were
  duplicates of each other; `E:\temp` held 20.36 GB nothing could find. Fixed
  volumes only — never removable or network.
- **`scanners_for(category, present_only=True)`** is what the tabs use: 74 of
  460 specs match anything on a given machine (comms 0/35, dev 8/121). The
  catalog still defines all of them; filtering is a display and scan decision,
  never a deletion.
- **`scan_cache.cached_scan(fn, min_age)`**, not `fn(min_age_days=...)`, from any
  tab. Overview, System Junk and Quick Cleanup all re-walk the same trees;
  %TEMP% here is 47.36 GB / 100k entries / ~3s per walk. 60s TTL, keyed on
  `__name__` (the catalog builds a fresh callable per tab, so identity never
  hits), copies its ScanItems (the tabs mutate `selected`), and `delete_items()`
  invalidates it.
- **Drivers and virtual disks never enter the checkbox tree.** `delete_items`
  deletes PATHS. Removing a `DriverStore\FileRepository` folder directly is how
  a machine loses a driver it still believes it has, so superseded packages get
  their own panel (`tabs/_driver_panel.py`) and `pnputil /delete-driver` behind
  a confirmation. Virtual disks stay `selected=False`, split by whether a
  hypervisor that could open them is installed at all — `E:\VMs\Ubuntu` is
  11.05 GB of orphan here, because VirtualBox was uninstalled and left it.
  Check for the PRODUCT, never for a file Windows ships anyway: `wsl.exe`
  exists on every Windows 11 install, so WSL counts only when `wsl --list`
  names a distribution.
- **`pnputil /enum-drivers` prints its HELP TEXT and exits 0 when unelevated**,
  and its output is UTF-16. `driver_store.parse_enum_drivers` returns `None`
  for the refusal, never `[]`, detecting it by the absence of `Published Name:`
  records. (Build 26300 Insider, 2026-12-06: unelevated `pnputil
  /enum-drivers` listed all 98 packages, exit 0 -- keep the guard for other
  builds. There `schtasks /query` was the partial one: 204 tasks unelevated
  vs 281 elevated, so `core/system_snapshot` never compares tasks across
  elevation.) Sizing is separate and needs no elevation: the `Active` value under
  `HKLM\SYSTEM\DriverDatabase\DriverInfFiles\<published>`. Five of eleven
  superseded packages here have no such key, so `package_size` returns `None`
  and the report lists them apart — an unmeasurable size counted as 0 quietly
  understates the total. Worth knowing before chasing it again: the 7.13 GB
  store yields **2.2 MB** of superseded packages; the gigabytes are DISM's.
- **A catalog path must be a CACHE folder, never the app's data folder
  around it** (audit 2026-10-10, `tools/cleanup_catalog_audit.py`, pinned by
  `tests/test_cleanup_catalog_audit.py`). 289 "safe" entries pointed at an
  app's whole data folder or a sign-in store -- the hosts file, Telegram
  `tdata`, Signal, Zoom recordings, Notepad++ unsaved tabs, saved Wi-Fi,
  Outlook's `.ost`/`.pst`, VPN keys -- and caution/danger ones (which the
  Thorough and Aggressive presets select) held VMs, databases, WSL distros
  and `WinSxS\Manifests`. Removed paths, disabled entries (with the reason)
  and the reviewed allowlist are all in `tools/cleanup_catalog_remediate.py`.
  Chromium/Electron apps keep `Cache`, `Code Cache`, `GPUCache` beside
  `Local Storage`, `IndexedDB`, `Network` (cookies): target the former by
  name, never their parent. `delete_items` also REFUSES any `.pst`/`.ost`
  and the Outlook data folders, whatever offers them -- the user keeps both.
- **`delete_items` refuses any path that IS, is INSIDE, or CONTAINS a sign-in
  store** (`held_user_data`: an `IndexedDB`, `Local Storage` or `Session
  Storage` folder, a `Cookies` or `Login Data` file; plus `SIGN_IN_STORES`
  by path -- `.aws`, `.azure`, `gcloud`, `TokenBroker`, `IdentityCache`,
  `OneAuth`, token files no name gives away), whichever scanner offered it. The
  catalog audit only ever read the JSON; two hand-written scanners
  (`scan_store_app_caches`, `scan_uwp_all_apps_cache`) offered every Store
  app's WHOLE `Packages\*\LocalCache` as "safe", and WhatsApp keeps its
  login in `LocalCache\EBWebView\Default\IndexedDB` -- it logged the user
  out after every Clean All Safe for weeks (2026-10-11). They now offer
  only `store_app_cache_dirs()`. A real-machine sweep with the guard found
  one more: `CyberGhost\BrowserCache` is a whole WebView2 profile (Login
  Data, Vpn Tokens), not a cache. A cache named "...Cache" is not proof.
- **`delete_items` deletes through `cleanup_scanner/deleter.py`, never
  `rmtree`** (2026-10-11). The old `rmtree(ignore_errors=True)` reported a
  whole item freed while files in use stayed, deleted cache ROOTS, and the
  sign-in guard's fail-closed walk refused all of `%TEMP%` over 25 unreadable
  subfolders. `delete_path(path, is_dir, *, keep_root=True,
  keep_newer_than_s=0, cancelled, skip)` returns a `DeleteReport(freed, files,
  locked, denied, kept_recent, cloud_only, cancelled)`:
  - A directory item's CONTENTS go and the root stays, unless the item sets
    `keep_root=False` (superseded versions, empty folders, orphaned profiles).
  - Links (symlinks, junctions, reparse-point DIRECTORIES) are unlinked, never
    followed -- the root too. A non-directory reparse FILE (hydrated OneDrive,
    dedup) is an ordinary file. A cloud placeholder (RECALL_ON_DATA_ACCESS |
    RECALL_ON_OPEN | OFFLINE) is NEVER deleted and counted in `cloud_only`:
    deleting it frees nothing locally and deletes the cloud copy. A directory
    is re-lstat'ed before descending.
  - `skip(path, is_dir)` is consulted for every entry and the root before any
    destructive op. `delete_items_report` -> `(report, refused, per_item)`
    runs `_refusal_reason` first and passes `_protected_entry` (`.pst`/`.ost`,
    `Cookies`/`Login Data`, `IndexedDB`/`Local Storage`/`Session Storage`) as
    `skip`, so the deleting walk enforces what the checking walk could not
    read. `delete_items` returns `(cleaned, problems)` counted per item.
  - Files in use are listed in `locked`, and naming who holds them is BEST
    EFFORT: Restart Manager (`lock_owners.owners_of`) is asked about the first
    64 locked files only (the counts in `locked_count` are always exact), a
    holder it cannot name is simply absent, and a `msedgewebview2.exe` holder
    is reported as the first non-WebView2 parent process, e.g.
    `ms-teams.exe (WebView2)` -- falling back to plain `msedgewebview2.exe`
    when the parent cannot be found. Nothing is queued for reboot.
  - Refusal (`_refusal_reason`) checks the path as written AND as resolved
    (`os.path.realpath`): a junction into a protected folder is refused. A
    top-level item whose `lstat` is refused is `denied` and a problem, not
    "absent". Cancellation (`cancelled=`) reaches the walk from every caller
    (`run_clean_safe`, `CategoryGroup`, `run_cleanup_safe_stage`); a cancelled
    run is still logged, flagged `cancelled`. An item removed at 0 bytes
    (empty folder, unlinked link) is logged in `largest` with 0.
  - Temp keeps files younger than 24 h (`keep_newer_than_hours` on the
    `temp_files` entry), because installers read their extracted files back;
    `user_crash_dumps` no longer targets all of `%LOCALAPPDATA%\Temp`.
  - Freed bytes are MEASURED. `cleanup_history.record_report(...)` writes
    `cleanup_deleted.json` (per-path `largest`, never raises); the History tab
    (`tabs/_history_tab.py`) and `DriveSummaryBar` (disk_usage on a Worker)
    read it and compute nothing. `_common.get_dir_size` is one scandir walk
    that skips links and placeholders (%TEMP% 2.48 GB: 0.92 s -> 0.55 s).
  Browser cleanup (`browser_scanner.delete_cache_entries` and
  `EnhancedBrowserScanner.delete_selected`) goes through the same
  `delete_items_report` since 2026-10-12: before, both used `rmtree` and
  credited the scanned size, so a cache a running browser held open was
  reported freed and never reached History.
  `tools/cleanup_delete_check.py` drives the deleter on a throwaway tree
  (locked file, junction, read-only file, 300-char path, fresh file, a
  `Cookies` file) and exits 1 on any mismatch.
- **The Discover tab (`cleanup_scanner/discover.py`, `tabs/_discover_tab.py`)
  lists cache-named folders the ENABLED catalog does not cover; it never
  deletes.** A candidate is skipped when it IS, or CONTAINS, a path a disabled
  catalog entry targeted -- never merely for lying BENEATH one: most disabled
  entries are whole-app roots (`%LOCALAPPDATA%\MathWorks`), rejected because
  the whole folder holds settings and sign-ins, and the caches inside them are
  exactly what Discover is for. OneNote's cache (unsynced pages) and
  `Microsoft\Windows\WebCache` (WinINet's live cookie/history database) are
  excluded by name. `tools/junk_hunt.py` is a thin CLI over the same engine.
- **`tools/cleanup_reader_sweep.py`** is the cleanup sibling of
  `security_refusal_sweep.py`. "Found nothing" is the CORRECT answer for most of
  this catalog, so it only reports a scanner whose target exists AND has content
  AND which returned nothing. That found three scanners that had looked
  plausible for as long as they existed — one measuring the Win+X folder while
  claiming to measure restore points, one looking where the search index has not
  lived since Windows 8, one offering the whole 7.13 GB DriverStore as a single
  delete. Run it unelevated; it exits non-zero on any finding.

### QuickCleanupModule (`src/modules/cleanup/quick_cleanup_module.py`)

Single-page dashboard with pie chart and auto-refresh. Uses `QuickCleanupTab` from `modules/ui/components/quick_cleanup_tab.py`.

- `_id_map` — maps category IDs to `(scanner_fn, safety)` tuples
- `_adv_scanner_map` — maps advanced category IDs
- `_do_scan_all()` — runs both main and advanced scanners in parallel via Workers
- `_toggle_advanced()` — reveals/hides the advanced panel
- `get_refresh_interval()` returns `60_000` (60s auto-refresh)
- `on_deactivate()` calls `stop_auto_refresh()` and `cancel()` to stop timers and workers

### DebloatModule (`src/modules/debloat/debloat_module.py`)

`DebloatModule` is a `CompositeModule` with three children: App Buster (below),
`DebloatToolsModule` (the three tabs below, `requires_admin = True`) and Store Apps.

`DebloatToolsModule` is a 3-tab module in `ModuleGroup.OPTIMIZE`:
- **Apps tab** — scans installed UWP apps via `Get-AppxPackage` (using `debloat_scanner.py`), shows table with checkboxes, Apply Selected / Apply All Safe. Protected apps (Store, Terminal, Get Help, Calculator, Notepad, Alarms) highlighted orange and require confirmation before removal.
- **Privacy & Telemetry tab** — loads tweak definitions from `privacy.json`, `telemetry.json`, `services.json`, `network.json`; shows status (Applied/Not Applied) per tweak; preset filters (Light, Full, Privacy-Focused, Custom)
- **AI & Navigation tab** — loads `ai_features.json` and `navigation.json`; same UI pattern

Restore points created via `BackupService` before any apply operation. TweakEngine detects status for every step type, and for `command`/`script` tweaks that carry a `detect` block — see **Tweak System** below for the five-value status vocabulary.

### QuickFixModule (`src/modules/quick_fix/quick_fix_module.py`)

Uses `_FixCard` widget subclasses for each fix. Cards run in background Workers. `QuickFixModule._workers` (plural, on the module) tracks all workers. Individual cards track `self._worker` (singular) for cancellation. `_FixCard` does NOT have a `_workers` list. `FixAction` also carries optional `confirm_text` (shows an Ok/Cancel dialog before running), `precondition` (a callable that can block the run with a status message instead), and `long_running` (routes to `core.long_op_pool` instead of the shared global pool) — added when this module absorbed Quick Cleanup's one-click panel and gained a search box and a `quick_fix_history.py` run log (2026-09-15 module consolidation).

### Tweak System (`src/modules/tweaks/`)

JSON definition files in `src/modules/tweaks/definitions/` define registry/script tweaks. Each entry has `steps[]` with one of these types:

| Step type | Fields | What it does |
|-----------|--------|--------------|
| `registry` | `key`, `value`, `data`, `kind` | Sets a registry value via `winreg` |
| `registry_delete` | `key`, `value` | Removes a value (some behaviour is only off when the value is *absent*, not 0) |
| `service` | `name`, `start_type` | Changes service startup type via win32service |
| `command` | `cmd` | Runs a shell command via `subprocess.run` with `CREATE_NO_WINDOW` |
| `script` | `command`, `revert_command` | Like `command`, with an explicit revert string |
| `appx` | `package` | Removes a UWP app via `Get-AppxPackage \| Remove-AppxPackage` |
| `scheduled_task` | `task_name` | Disables a scheduled task (`task_name` MUST start with `\`) |

`tweak_engine.py` applies tweaks via `TweakEngine.apply_tweak()` and detects state via
`TweakEngine.detect(tweak) -> DetectionResult(status, reason, steps)`.
`detect_status()` still returns just the string, for the Qt signal.

**Status vocabulary — five values, and "unknown" now means what it says:**

| Status | When |
|--------|------|
| `applied` | every applicable step is in place |
| `not_applied` | none are — *including when the key or value does not exist*, which is Windows sitting at its default |
| `partial` | some steps in place, some not |
| `not_applicable` | nothing to do here: the `applies_to` gate fails, or the targeted service / scheduled task / appx package is not on this machine |
| `unknown` | we genuinely could not find out (access denied, or a `command` step with no `detect` block) |

Every result carries a `reason` — the sentence the row's tooltip and the details
panel show. A bare "Unknown" with nothing behind it is the bug this design exists
to prevent; `test_command_unknown_still_explains_itself` pins that.

**Two things are easy to get wrong here:**

- **A missing registry key is `not_applied`, not `unknown`.** It was the latter for a
  long time, which made most of the Network tab read "? Unknown" on a clean install.
  Only `ERROR_ACCESS_DENIED` (5) produces `unknown`; `ERROR_FILE_NOT_FOUND` (2) is a
  definite answer. Set `"absent_means": "applied"` on a step when Windows' default
  already *is* the desired state.
- **`service_exists()` / `scheduled_task_exists()` return `Optional[bool]`.** `False`
  means not installed (→ `not_applicable`); `None` means the query itself failed
  (→ `unknown`). Collapsing the two tells the user a service is absent when it is
  merely unreadable.
- **A revert undoes the KEY as well as the value.** `StepRecord.key_created`
  records, at apply time, that `CreateKeyEx` made the key — `BackupOutcome.ok`
  with `exported` False means there was no key to export. `revert_step` then
  removes it, but only when it deleted the value, only when the key is empty
  *right now*, and never a parent. It is not inferable at revert time: a key's
  mere existence can be the whole point (`pol_parser` meets key-only policy
  records on this machine), so deleting an empty key the app did not create
  would be a change dressed up as an undo. Without this, an elevated LLMNR
  round-trip reported "back to exactly what it was" while leaving
  `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` behind, empty.
- **`backup_registry_key` returns a `BackupOutcome`, and `ok` is not
  `exported`.** `reg export` answers rc=1 both for a key that is not there and
  for one it was refused (measured: a missing key and `HKLM\SECURITY` are
  indistinguishable by return code), so the key's existence is checked
  separately. "Nothing to back up" is fine; "no way back" is logged at ERROR
  naming the key about to change.

**`applies_to`** (optional, per tweak) gates on the machine, evaluated by
`os_context.py`: `min_build` / `max_build` (a build number or an alias like `"23H2"`,
`"WIN11_24H2"`), `os`, `editions`, `not_editions`, `arch`, `requires_gpedit`
(→ not applicable on Home/S, where policy values are written but ignored),
`client_only`, `server_only`.

**`detect`** (optional, per tweak) overrides step-derived detection — this is how a
`command`/`script` tweak becomes checkable at all, and
`test_command_tweaks_declare_how_they_are_detected` requires one on every such tweak.
It takes a probe object or a list of them, using any step type plus:
`registry_key_exists`, `registry_key_absent`, `powershell` (`script` +
`applied_when`, must be read-only — it runs on every sweep), `file_exists`,
`file_absent`, and `none` (+ `reason`, for repair actions with no state to read).

**`os_context.py`** caches the build, edition, architecture, per-service existence,
per-task status and the whole `Get-AppxPackage` list for the process lifetime.
`get_os_context()` is the singleton; `reset_os_context()` exists for tests.

**`TweakEngine.detect_many()`** runs a sweep across a thread pool. The cost is
dominated by process launches (schtasks, powercfg, PowerShell), which block with the
GIL released — this took the 696-tweak sweep from ~17 s to ~6 s.

Definition files (20 categories, ~700 tweaks; each file's `category` field must match
the tab name in `_CATEGORY_FILES`, enforced by `test_tweak_definitions.py`):
`privacy`, `performance`, `telemetry`, `ui_tweaks`, `services`, `gaming`, `security`,
`network`, `ai_features`, `navigation`, `explorer`, `taskbar_start`, `power`, `input`,
`updates`, `defender`, `browser`, `storage`, `multimedia`, `remote`.
Plus `debloat.json` (120+ `appx` removals) and `definitions/builtins/*.json` (presets).

`tests/test_tweak_definitions.py` validates every file structurally — unique ids, hive
names, DWORD-vs-SZ data types, absolute scheduled-task paths, known `applies_to` keys.
Run it after touching any definition file; it is the only thing that reads them.

`tools/tweak_refusal_sweep.py` is the behavioural counterpart, and the sibling
of `tools/security_refusal_sweep.py`: it detects all ~700 tweaks against the
real machine and asks which of them state a verdict on top of a read that was
refused. Run it **unelevated** — elevated there is nothing to refuse. Audited
2026-08-29: 696 tweaks, none. `_aggregate` may conclude "not in place" while
one step is unreadable (a step that is definitely missing settles it), and it
appends "(N step(s) could not be checked)" when it does — disclosed
uncertainty is fine, a swallowed refusal is the bug.

**Apps tab** (`AppManagerTab` + `app_catalog.py`) — three lists: installed AppX
packages, installed programs (Win32/winget), and the catalog of installable
apps. The two removal queues are separate (`_remove_queue` vs
`_remove_winget_queue`) because they are removed by different commands, and
`queued_changes()` reports them under `remove` and `remove_winget`.

- **A removal is verified, never assumed.** `Get-AppxPackage 'X' |
  Remove-AppxPackage` and `winget uninstall` both exit 0 while removing
  nothing, so `remove_appx`/`remove_app_winget` require positive evidence both
  ways — listed before, not listed after — and a list that could not be *read*
  is never read as "it is gone".
- **"Still installed" does not mean the removal failed.**
  `Microsoft-Windows-AppXDeploymentServer/Operational` records every deployment
  attempt and is readable unelevated. `JAMSoftware.TreeSizeContextMenu` is
  removed successfully and then re-added ~10s later from TreeSize's own
  install directory, so `remove_appx` consults that log and reports the path
  that put it back. Generalise it: when an API's answer is unsatisfying, read
  the log or file Windows itself writes.
- **`winget list` must be parsed by COLUMN, from the header offsets.** 24 of
  139 rows here carry an id with spaces (`ARP\Machine\X64\AMD Catalyst Install
  Manager`), and names carry their own dots ("7-Zip 26.02 (x64 edition)"). The
  old "first whitespace token containing a dot" heuristic returned 66 junk ids
  out of 126 — `.NET`, `Drv_3.00.0045`, bare version numbers — and those ids
  are what marks a catalog entry already installed.
- **`MSIX\…` rows are AppX packages under another name** and are excluded from
  the desktop list, or the tab offers two different removals of one thing.
  `ARP\…` and `MSIX\…` are both winget's internal handles, never real ids.
- **Uninstall by `--id … --exact`**, never a bare positional query: a query
  matches id, name *or* moniker, so it can hit several apps and refuse — and an
  ARP id contains spaces.
- Plenty of apps are installed under an ARP id rather than the id the catalog
  knows (Chrome is `ARP\Machine\X86\Google Chrome`, with no `Google.Chrome` row
  anywhere), so the catalog's "Installed" marker also matches on an **exact**
  name. Prefixes would mark Notepad++ installed because Notepad is.
- `populate_installed*` sets a check state on every row and each one fires
  `itemChanged`; `_populating` is what stops a refresh queueing every app on
  the machine for removal.

### Security Dashboard (`src/modules/security_dashboard/`)

181 actionable controls (163 + the 18 per-rule ASR controls) in eight category tabs.
`security_reader.py` reads, `catalog/` describes each control (steps, risk,
`read_value`), `staging.py` collects pending changes, `applier.py` writes via
`TweakEngine`, `reverting.py` undoes, `profile.py`/baselines compare.

**`security_reader.py` is split by area into `readers/`** (2026-12-05):
`security_reader.py` keeps the helpers (`_ps`, `_reg_read`, `_wmi_namespace`,
...) and the aggregation (`get_overview_status`, `get_extended_status`) and
re-exports every reader at its end, so `security_reader.check_x` still works.
Tests patch helpers ON `security_reader`, so a moved reader calls them as
`_sr._ps(...)` (and siblings' names as `_sr.<name>`), never by a direct
import -- an imported copy would not see the patch. Never import a
`readers.*` module directly; go through `security_reader`.

**Attack Surface Reduction is per-rule, not one count** (2026-10-15).
`asr_rules.py` (Qt-free) holds Microsoft's documented 18 client rules
(GUID/name/why); `catalog/defender.py` gives each its own control that
`Add-MpPreference`/`Remove-MpPreference`s a SINGLE rule by GUID
(`Set-MpPreference` on the whole Ids/Actions array would rewrite every other
rule). The action codes are read from the installed
`%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules\Defender\
MSFT_MpPreference.cdxml` (`MpPreference.ASRRuleActionType`: Disabled 0,
Enabled 1, AuditMode 2, NotConfigured 5, Warn 6). Microsoft's three "Standard
protection" rules carry `desired=True` and join the recommended baseline; the
other fifteen are `desired=None` -- which an environment should enforce
depends on what it runs. `AsrRuleActionType` has no `ValidateSet` on
`AttackSurfaceReductionRules_Actions`, but the way back is `Remove-MpPreference`
(NotConfigured = Windows' default). Rules are off by default on every machine,
so an unconfigured rule is a definite answer, not "unknown".

**`check_defender_exclusions` lists the exclusions, not just their count.**
An admin can now read which paths/processes/extensions/IPs are exempt (capped
at 8 per category with a `(+N more)` suffix); `ExclusionIpAddress` is counted
too -- that is the one an attacker adds to keep a C2 reachable. The redaction
rule is unchanged: unelevated, Defender answers with the single string
`"N/A: Must be an administrator to view exclusions"`, which is a refusal
(`available: False`), never one exclusion.

**Incident Triage tab** (2026-10-15; replaced the flat "Security Events"
list): `incident_triage.py` (Qt-free) + `triage_tab.py`. "Did anyone get in,
and what changed?" over a 1/7/30/90-day window, as grouped findings
(severity, count, first/last, evidence, what to do) from Security (4625,
4740, 4720/4722/4726, 4738 by a person, 4728/4732/4756, 1102, 4719, 4624 type
10 only), System (7045, 104), Defender Operational (1116/1117, 5001, 5007),
PowerShell 4104 at Level 3 and Task Scheduler 106. ~0.6 s elevated. Measured
here, each shaping a rule:
- 7045: 140 installs / 65 services in 30 days. A binary in a user-writable
  folder or started via a script host is HIGH -- HWiNFO's kernel driver from
  `AppData\Local\Temp` is the real example. Judge the EXE path only
  (CyberGhost's service passes a `systemprofile\AppData` ARGUMENT); resolve
  `\SystemRoot\`, `\??\` and bare `system32\...` driver paths first;
  `ProgramData\Microsoft\Windows Defender` is admin-only.
- Defender 5007: 593 events, 14 that matter (`\Exclusions\` added). 5001
  (real-time off) is INFO when Security Center (`root/SecurityCenter2`
  `AntiVirusProduct`, middle byte of productState 0x10/0x11 = on) reports
  another AV on -- matched by EXACT name, because "Bitdefender" contains
  "defender" (that bug shipped for one run).
- 4104 Level 3 is PowerShell's keyword heuristic: CDXML `Cmdletization`
  wrappers (~75 here) are counted apart as benign; the rest grouped by text.
- 4738 by SYSTEM (Microsoft-account sync, 19 here) is dropped.
- Task creation is unrecorded by default (TaskScheduler/Operational off, 4698
  needs Other Object Access auditing): an UNKNOWN finding pointing at Audit &
  Logging, never "no tasks". Unelevated, Security is one UNKNOWN finding
  ("not a clean result"); System, Defender and PowerShell still answer
  (verified with a `runas /trustlevel:0x20000` token).

**The rules here are all one rule: a refusal is not an answer.**

- **`SecurityControl.read()` returns `None` for "we could not look", and it is
  never collapsed into `False`.** A reader signals that with
  `available: False`; without it, `read()` falls through to `read_value`, whose
  tests are things like `"Protected" in status` — and "Requires administrator"
  does not contain "Protected", so a refused BitLocker read answered `False`,
  i.e. "your system drive is NOT encrypted". `read()` is what staging,
  baselines and profiles compare, so this is not only a card label.
  `tools/security_refusal_sweep.py` asks all 163 controls whether any of them
  answers with a value after being refused — **run it unelevated after
  touching a reader**; elevated there is nothing to refuse.
- **Never treat `rc == 0` as success.** `snapshots._looks_refused(rc, out, err)`
  exists because `Get-BitLockerVolume`, `Get-Tpm`, `dism` and `netsh` all
  refuse while exiting 0, some writing the reason to *stdout*.
- **Being refused costs real time, so do not buy a refusal twice — or once, if
  it is certain.** The `MicrosoftVolumeEncryption` and `MicrosoftTpm`
  namespaces take a fixed ~5s to deny an ordinary user;
  `_wmi_namespace` caches a denial per namespace AND skips those two outright
  when unelevated, since a process cannot gain elevation while it runs.
  `root\Microsoft\Windows\Defender` answers unelevated and is deliberately not
  in that set. This took Device & Boot from 16.79s to 1.26s.
- **A write is verified by reading the control back, after dropping the
  snapshot caches once per batch** — `BackupService` reporting success is not
  evidence the machine moved.

Tools (all real-machine, none of them press a button unless asked):
`security_catalog_check.py` (+`--apply <id>` for one full round-trip,
`--compare a.json b.json` to diff an elevated run against an unelevated one),
`security_refusal_sweep.py`, `security_pane_timing.py`, `security_apply_dryrun.py`,
and the `*_render.py` trio. `Start-Process -Verb RunAs` cannot redirect output,
so anything elevated goes through a `.ps1` wrapper that writes its own log.

#### Audit & Logging tab (2026-10-15)

`Category.AUDIT_LOGGING` ("Audit & Logging", `catalog/audit_logging.py`),
readers in `log_readiness.py` and `audit_policy.py`. Controls 152 -> 163.
Measured here (2026-10-15), each of which shaped the code:

- **M1** Security/System/Application are at the 20 MB default, circular. CIS
  Windows 11 L1: Security >= 196,608 KB, System and Application >= 32,768 KB.
  Targets are `security_log_size` 192 MB, `system_log_size` (WRITES 64 MB,
  threshold 32 MB), `application_log_size` 32 MB, `powershell_log_size` 256 MB.
  `wevtutil gl` answers unelevated, so the size is known without elevation.
- **M2/M3** Size is not the metric, COVERAGE (now - oldest event) is:
  PowerShell/Operational is full at 15 MB with about ONE day of history
  (Script Block Logging fills it); System/Application go back six weeks.
  `LogStatus` timestamps keep their UTC offset.
- **M4** `TaskScheduler/Operational` is DISABLED by default
  (`taskscheduler_log_enabled`).
- **M5** Reading the Security log and `auditpol /get` need elevation
  (`wevtutil qe Security` -> access denied; auditpol 0x522/1314). A refusal is
  detected from stdout+stderr WHATEVER the exit code (wevtutil can refuse with
  exit 0), and an `<Event` in a reply is trusted over refusal wording inside it
  (a 4625's own message can say "access is denied"). Security coverage is
  therefore "needs administrator rights" unelevated.
- **M6** Sysmon is absent (channel does not exist): `sysmon_installed` is
  read-only; deploying a kernel driver is out of scope.
- **M7** `check_audit_policy` only COUNTED subcategories from localized text.
  The six `audit_*` controls (Process Creation, Logon, Account Lockout, Audit
  Policy Change, ...) now address each subcategory by GUID --
  `auditpol /get /subcategory:{GUID} /r` and `/set` -- never by display
  name. Addressing by GUID is language-independent; READING is not: only the
  four English Inclusion values below are recognised, so a localized Windows
  reads "unknown" rather than a value.
- **Exact-value rule**: the Inclusion Setting is matched against exactly four
  values (No Auditing / Success / Failure / Success and Failure,
  case-insensitive, trimmed). Anything else is `None` with a reason, never a
  substring guess (a localized OS shows "unknown", not a wrong value).
- **Nonzero-exit rule**: any nonzero `auditpol` exit is a refusal and gates
  parsing (1314 = needs administrator); a zero exit is not proof either.
- **Moved ids**: `security_log_size` and `system_log_size` lived in Device &
  Boot and keep the SAME ids so saved profiles resolve. They were numeric (MB)
  and are now bool; `staging.ChangeSet.add` migrates a legacy numeric value
  (value_MB >= threshold) with a WARNING, so an old `system_log_size: 64`
  profile never shrinks the log. Baselines (recommended/hardened) gained the
  new ids.
- **Audit on/off semantics** (final review): Apply passes ONLY the wanted
  flags, each `:enable` (Process Creation -> `/success:enable`), and never
  `:disable` -- `auditpol` leaves an unmentioned flag as it is, so a machine
  auditing Failure keeps it. Off = set exactly the Windows default (Logon is
  Success+Failure from Windows 10 1809, Success only on older builds, per
  Microsoft's Advanced Audit Policy docs).
- **Exact revert (`SecurityControl.revert_probe`)**: a `command` step is
  marked reverted without running anything, and these readers answer a bool,
  so the log-size, Task Scheduler and audit writes are `script` steps with a
  `revert_template` (`${old}`) and a `revert_pattern`. `ChangeSet.add` calls
  the control's `revert_probe` once and stores the token on the
  `PendingChange`: exact `maxSize` bytes (`\d{1,12}`), `true`/`false`, or one
  of the four `/success:X /failure:Y` pairs (`audit_policy.REVERT_PAIRS`). The
  token reaches the shell only if the probe's own check AND the step's
  `revert_pattern` match in full. A probe that reads nothing (unelevated
  auditpol) stages the change with `staging.NO_PROBE_NOTE` in the review
  dialog and no revert command; the elevated child re-stages and probes again.
  `process_cmdline_auditing` stays a registry step (BackupService restores the
  before-value). `tests/test_audit_logging_revert_roundtrip.py` drives stage
  -> apply -> revert through the real pipeline against a stateful fake.
- **Elevated round trip DONE (2026-10-15)**: `tools/audit_logging_roundtrip.py`
  (elevated; exits 1 on a mismatch) drives stage -> apply -> revert through the
  real pipeline and compares the RAW state (`wevtutil gl`, `auditpol /r`, the
  registry) before and after. All 9 controls that had something to stage came
  back exactly: the four log sizes (Security 20 MB -> 192 -> 20, PowerShell
  15 -> 256 -> 15), Task Scheduler false -> true -> false, the 4688
  command-line value absent -> 1 -> ABSENT (not 0), Process Creation, Account
  Lockout and User Account Management back to their exact pairs. Logon,
  Security Group Management and Audit Policy Change were already in place
  (nothing staged). Every subcategory's Windows default in `SUBCATEGORIES`
  matched this never-configured machine read elevated. Elevated, the Security
  log at 20 MB held only FOUR days (oldest event 2026-10-11).
  Unelevated, 6 of the 11 new controls read "unknown" (refused),
  correctly; `tools/security_refusal_sweep.py` finds none answering after a
  refusal. `tools/audit_logging_check.py` prints readiness + persistence
  counts; `tools/audit_logging_shot.py` renders the tab off-screen.

### UpdatesModule (`src/modules/updates/`)

5-tab module in `ModuleGroup.TOOLS`, `requires_admin = True`. This installs updates — it is a different thing from `DiagnoseModule`'s embedded Windows Update *log* viewer.

- **App Updates tab** (`_AppUpdatesTab` in `updates_module.py`) — winget-based via `winget_updater.py`. Live filter box, "Package Details" (`winget show`), "Add to Blocklist", post-update verification. "Update All" is routed through the same per-item loop as "Update Selected" rather than one opaque `winget upgrade --all` call, so progress/pass-fail is per-package.
- **Windows Updates tab** (`_WinUpdatesTab`) — WUA COM via `windows_updater.py`'s `fetch_pending_updates()` / `install_updates_iter()` (per-item downloader/installer calls, real progress). Hide/show-hidden support, an opt-in restore point before install (`core/system_restore.py` — a real `Checkpoint-Computer`, NOT `BackupService.create_restore_point`, which is this app's own separate revert-log mechanism), post-install verification, WU HRESULT decoding (`core/wu_error_codes.py`). **Details** opens the selected update's KB/support/more-info links and description; **History** is the searchable, date-filtered, paginated table from `history_dialog.py`.
- **Microsoft Store tab** (`_StoreUpdatesTab`, `store_updates_tab.py`) — renders the `source == "msstore"` subset of the *same* winget scan the App Updates tab already ran, dispatched via `UpdatesModule._on_app_updates()` → `_store_tab.set_updates()`. Does **not** run its own winget scan. "Verify Store Updates" triggers `core/mdm_store_trigger.py` (MDM CIM class — needs `COMWorker`).
- **Run All tab** (`_RunAllTab`, `run_all_tab.py`) — runs checked stages (wu/winget/store/cleanup/dism) sequentially in one worker, then writes run history and an HTML report.
- **Settings tab** (`_UpdateSettingsTab`) — blocklist editor, verify/restore-point/driver toggles, the effective-policy table (`update_policy.py`) and the Task Scheduler wiring for `--unattended` mode.

**A winget update counts only when the installed version READ BACK says so** (`core/winget_list.py`, 2026-10-12). `install_update` returns an `UpdateOutcome(state, detail)` — `UPDATED` / `UNCONFIRMED` / `NOT APPLICABLE` / `NEEDS USER` / `FAILED` — decided by `winget list --id X --exact` after the upgrade, parsed by column. The old code counted "No applicable upgrade" as success and called a package updated when it was ABSENT from a re-scan, which a failed re-scan grants to every package at once. A version that moved off the old one is an update even when it is not the newest offered (winget installs the newest installer that applies); "Unknown"/"< x" versions, an unreadable list and an installer that asked for a restart are `UNCONFIRMED`, never `UPDATED`. App Buster's update action decides through the same `verdict()`. `updates.verify_after_update` off skips the read-back and reports `UNCONFIRMED`.

**Every winget call is forced non-interactive** (2026-10-15). `_run_winget` appends `--disable-interactivity` to whatever args it is given, so no subcommand can block on a prompt. Measured on a real Update All run: `winget upgrade --id Blizzard.BattleNet` had `--silent` but not the flag, printed "Specify the install root:" and died with `0x8a150042 : Error reading input in prompt`. `winget_list.refusal` now recognises that wording (plus "requires an install location") and returns a `NEEDS INPUT` state telling the user to update that package by hand, instead of a bare UNCONFIRMED.

**The WU table shows size as the upper bound it is.** `IUpdate.MaxDownloadSize` is the maximum, not the delta: the Defender security-intelligence update reported 1539 MB (its whole bundle). `windows_updater.size_text()` prints `≤ max`, or a `min–max` range when `IUpdate.MinDownloadSize` (present in wuapi.dll's type library) is smaller; the disk-space preflight still uses the maximum. The table also gained a **Severity** column (`IUpdate.MsrcSeverity`) and a **Restart** column (`IUpdate.InstallationBehavior.RebootBehavior`, from `tagInstallationRebootBehavior`: `irbNeverReboots` 0, `irbAlwaysRequiresReboot` 1, `irbCanRequestReboot` 2), and the status line summarises "N critical/important, M need a restart". Unreadable fields are "—", never a guess.

**Shared stage logic** (`stage_runners.py`): `run_wu_stage` / `run_winget_stage` / `run_store_stage` / `run_cleanup_safe_stage` / `run_dism_stage`, each `(app, log_fn, is_cancelled_fn) -> dict`. Used by *both* `_RunAllTab` (threaded, `is_cancelled=lambda: worker.is_cancelled`) and `unattended_runner.py` (headless, `is_cancelled=lambda: False`) — extend this file rather than duplicating stage logic in either caller. `normalize_stage_data()` flattens the per-stage result dicts into the shape `report_generator.py` / `history_writer.py` expect.

**Blocklist** (`core/blocklist.py`): `is_blocked(name, id, patterns)` is fnmatch-based — a pattern with no `*` is auto-wrapped as `*pattern*`. Stored at config key `updates.blocklist_patterns` (`list[str]`), not a separate file. `add_pattern(app, pattern)` backs the "Add to Blocklist" button on both the winget and WU tabs. `matching_offers(pattern, offers)` previews what a new pattern would hide; the exclusion dialog shows that live, from the offers of the last scans.

**Run safety spine** (2026-10-28, roadmap batch 2):

- `run_checkpoint.py` — durable `updates/run_checkpoint.json`, written atomically before the first change and after each item (`begin`/`item`/`finish`). A run that dies leaves `status: running` with a dead PID; `unfinished()` reports it (psutil, with a recycled-PID guard), and Run All shows it in a warning label and in the pre-run dialog. `item()` never invents a checkpoint when none was begun, so per-tab installs stay safe.
- `reboot_preflight.py` — `assess()` combines pending-restart evidence (`core/pending_reboot`, not the judge) with an unfinished checkpoint and returns the lines shown before Run All and before a manual WU install. An unreadable restart state is reported, not treated as "no".
- `reboot_reconcile.py` — records `updates/pending_restart.json` for WU items that asked for a restart, then judges the first scan after the reboot. Winget/Store items are CONFIRMED only when the installed version advanced or a successful scan no longer offers them; WU items are never called installed from a cleared flag — that is `restart_cleared_unverified`. Results also go to the activity ledger (context `post_reboot`) and the timeline, and a banner on the Updates module summarises them.
- Checkpoints are begun by Run All, `--unattended`, the App Updates batch and the manual WU batch, and per item in `run_wu_stage` / `run_winget_stage`.

**Visibility batch** (2026-10-28, roadmap batch 3):

- `core/operation_lock.active_owner()` — the holder of a LIVE operation: the in-process lock, or another process whose sidecar PID is still alive. A crashed holder's sidecar is ignored. `UpdatesModule` polls it every 1.5s while the module is active, shows a banner and calls `set_maintenance_busy(owner)` on the App/Windows/Run All tabs, which disable their install/run buttons but never Stop.
- **Details** (`wu_details_dialog.py`) — the WU table's Details button renders the selected update: KB links to `support.microsoft.com/help/KB…`, `SupportUrl`, `MoreInfoUrls`, description, classification/severity/restart. `WindowsUpdate` now carries `kb_ids`, `support_url`, `more_info_urls`, `description` captured at scan time. Only `http(s)` values become links; everything is HTML-escaped.
- **History** (`history_model.py` + `history_dialog.py`) — the old last-30-lines dump is replaced by a 2000-entry dialog: search over title/result/decoded HRESULT, 7/30/90-day filter, 100 rows per page. `patch_status.HistoryEntry` gained `operation` (1 install, 2 uninstall) and `read_history(operations=...)`.
- **Policy** (`update_policy.py`) — effective quality/feature deferral, pause expiry, deadlines, active hours, target release, preview builds, driver/exclusion and WU-access flags, read from `Policies\...\WindowsUpdate`, `\AU`, the PolicyManager MDM scope and the UX settings key, each row with its provenance. Missing keys are "not configured"; refused scopes are listed as unreadable. Rendered in Settings' policy table.

**Sources & filtering batch** (2026-10-28, roadmap batch 4):

- **Ownership** (`update_ownership.py`) — managed-by (WSUS / WUfB / MDM), WSUS server + status server, target group, per-class update source, internet-location policy and MDM enrollments (`HKLM\SOFTWARE\Microsoft\Enrollments`). Read from the same policy scopes via the public `read_registry_scopes()`; a refused scope is listed, never reported as unmanaged. Settings renders it above the policy table.
- **Scan history** (`scan_history.py`) — last 50 successful snapshots per source; the first scan reports no diff (not "everything is new"), and a failed scan is never recorded. New/changed/`gone` are compared by id; both tabs show a collapsible changes panel.
- **Filters and "update visible"** — App tab: search + source + result filters; WU tab: search + severity + classification + restart. "Update Visible"/"Install Visible" act on exactly the rows left visible. Header-click sorting sorts `self._updates` itself (never `QTableWidget` sorting) so a row index stays the model index for selection/install; the choice persists in `updates.sort_apps` / `updates.sort_wu`.

**Categories, progress, uninstall** (2026-10-28, roadmap batch 5):

- **`wu_categories.py`** — Defender / Feature / Driver / Preview / .NET / Security / Quality from classification + title. Run All and `--unattended` skip feature upgrades unless `updates.allow_feature_updates`, skip preview/.NET unless `updates.allow_optional_updates`, and skip drivers unless `updates.allow_auto_drivers` (all three in Settings; batch 6 moved drivers to their own gate); the skip is logged with the setting to change. A manual WU batch that contains a feature upgrade asks a dedicated confirmation. The WU status line shows the category summary; the filter row gains a category selector.
- **Progress/stall** — stage runners log `Phase: scanning|installing|verifying|cleaning`. Run All hides those lines, shows `Installing… 4m 12s`, and appends `no output for 3m` when nothing has arrived for `STALL_AFTER_S` (180s). It reports, never cancels.
- **Uninstall (#20)** — `windows_updater.uninstall_update(kb)` finds the installed software update, refuses when `UninstallationBehavior.CanUninstall` is False, and calls `IUpdateInstaller.Uninstall()`. The History dialog enables "Uninstall update…" only for a succeeded KB installation; the tab confirms, honours the restore-point setting, records the result in the activity ledger + timeline and re-scans. `history_model.kb_of_title`/`uninstallable` gate it.

**Driver routing, download split, security identifiers** (2026-10-29, roadmap batch 6):

- **Download/install split (#14)** - `windows_updater.download_updates_iter()` uses `IUpdateDownloader` and creates no installer; `WindowsUpdate.downloaded` is set only on WUA success. WU tab "Download Selected" reports progress and a timeline event; `install_updates_iter()` reuses `IsDownloaded`, so a later Install consumes the cache. A failed download leaves the offer installable and never reads as installed.
- **Driver routing (#05)** - `WindowsUpdate.driver` comes from `IUpdate.Type == utDriver` (plus `DriverClass`/`DriverManufacturer`); `wu_categories.category_of()` trusts that flag over a quality-looking title. `split_for_automatic(..., allow_drivers=...)` skips drivers by default EVEN with `allow_optional`; `updates.allow_auto_drivers` (Settings, off by default) is the only automated opt-in. A manual WU batch containing a driver asks a driver-specific confirmation, and "Driver Manager" publishes `NAV_REQUEST_MODULE` so the offer is approved per device there. Do not turn `allow_auto_drivers` on by default.
- **Security identifiers (#13)** - `security_bulletins` / `cve_ids` are read from `SecurityBulletinIDs` / `CveIds` when the build exposes them; Details links MSRC bulletins to the Microsoft archive and CVEs to NVD. Windows Update usually publishes no CVE, so an absent identifier is stated, never invented; the WU search covers both fields.

**Download controls** (2026-10-29, roadmap batch 7):

- WU tab **Download Visible** downloads exactly the rows the filters leave visible (never pending-restart rows). **Stop** cancels `_op_worker` only - the current install/download worker - never a scan; `_op_worker` is cleared on result/error and in `_cancel_all`. Both iterators check cancellation between items, so the item in flight finishes and its real outcome is still recorded.

**Final waves** (2026-10-29, roadmap batches 8-10):

- **Safer install order** - `windows_updater.order_for_install()` is a stable partition: offers that never reboot (`reboot == "0"`) first, everything else (including an unreadable field) after them. Manual WU installs and `run_wu_stage` use it so a restart-required update cannot cut a batch short.
- **History export + download filter** - `history_model.entries_to_csv()` exports the filtered history (UTF-8 BOM, csv quoting, decoded HRESULT detail) through the History dialog. The WU filter row has a download-state selector alongside severity/classification/restart/category.
- **Driver Manager deep link** - `NavRequestData.payload` is passed to `receive_navigation(payload)`. Updates sends the selected driver's manufacturer (or class); Driver Manager applies it as a filter (and now matches publisher too). `open_path(path)` behaviour is unchanged for TreeSize.
- **Store verification** - `store_verify.py` snapshots `Get-AppxPackage` versions, triggers the Store scan, then re-reads for up to 90 s. A moved version is reported by name/old/new and stops the poll; a quiet window says the Store may still be updating; a refused enumeration says nothing is verified. Never turn "no change" into "up to date".

**Offer export and row actions** (2026-10-29, roadmap batch 11):

- `export_csv.py` is Qt-free and exports exactly the rows the filters leave visible; `app_offers_to_csv` / `wu_offers_to_csv` include versions, category, severity, restart, size bounds, downloaded/driver flags and security identifiers. Writes are UTF-8 with BOM; unknown sizes are empty.
- Both update tables have row context menus. WU rows expose Download/Install/Details/Blocklist/Driver Manager/Copy KB; App rows expose Update/Details/Blocklist/Copy ID. Machine-changing actions use the same guarded methods as the toolbar and are disabled during a scan, another operation, or for pending-restart rows. Held AMD rows only offer Copy/Export.

**Hidden offers, restart, activity export** (2026-10-29, roadmap batch 12):

- `windows_updater.unhide_update()` clears `IsHidden` on the live identity; the WU Hide button becomes **Unhide Selected** when every selected row is hidden (mixed selections hide). A missing identity refuses with a re-scan hint.
- The reboot banner has **Restart now**: confirmation first, refused while an install/download/scan runs, then `shutdown /r /t 60` plus a timeline event and a `shutdown /a` cancellation hint. Never scheduled automatically.
- `activity_ledger.entries_to_csv()` + the Activity widget's **Export CSV** write the filtered ledger rows (not just the 20 displayed); missing versions stay empty.

**Per-app Store updates** (2026-10-29, roadmap batch 13):

- `store_update.update_apps()` upgrades selected msstore offers through the same `install_update` path as the App tab (EULA flags, verification, portable handling), records each outcome with `context="store"`, and returns `[(AppUpdate, UpdateOutcome)]`. Cancellation is between packages; a running installer is never killed.
- The Store tab's **Update Selected** is gated on a selection and the operation lock, confirms the package list (no rollback), and re-scans the shared winget source on completion. The module passes app/finish callbacks and includes the tab in operation-owner polling.

**Deferred categories in the report** (2026-10-29, roadmap batch 14):

- `run_wu_stage` now returns `deferred = {category: count}` on EVERY path, not only when nothing was runnable. `normalize_stage_data` forwards it as `wu_deferred`.
- The maintenance report adds a "Deferred by settings" card/section naming skipped categories and counts, and says the category gate is off in Updates > Settings. Zero/empty mappings add nothing; raw category keys are kept if unknown.

**Optional app/Store restore point** (2026-10-29, roadmap batch 15):

- `restore_before.ensure_restore_point()` is off by default (`updates.restore_point_before_app_updates`); when on, the App Updates batch, Store **Update Selected** and `run_winget_stage` create `Windows Client Tool - <purpose>` before the first install and refuse the batch if Windows cannot create it. The WU restore-point setting is separate and unchanged.

**Store changes since the previous run** (2026-10-29, roadmap batch 16):

- `store_verify` persists `updates/store_snapshot.json` (atomic, names/versions only). `run_store_stage` snapshots before triggering, reports versions moved since the previous snapshot, and saves the new one. A first run records a baseline; a refused enumeration is "changes unknown", never "no changes". Run All does not wait for the Store.
- The maintenance report lists the changed Store apps or says versions were unreadable; `normalize_stage_data` forwards `store_changed`, `store_previous_at`, `store_read_refused`.

**Pause/resume Windows Update** (2026-10-29, roadmap batch 17):

- `update_pause.py` writes the five documented UX REG_SZ values under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\UX\Settings` (`PauseFeatureUpdatesStartTime`/`EndTime`, `PauseQualityUpdatesStartTime`/`EndTime`, `PauseUpdatesExpiryTime`) in UTC, clamped to Windows' 35-day limit. `read_pause` treats missing values as "not paused"; refused reads/writes return a reason, never a silent success.
- Settings' Pause box requires admin and confirmation; Resume deletes only those five values, leaving policy/MDM keys intact, then refreshes the policy table.

**Windows Update service health** (2026-10-29, roadmap batch 18):

- `wu_health.py` reads state/start type for wuauserv, BITS, cryptsvc, msiserver, dosvc and TrustedInstaller (pywin32). Refused rows keep their error text and never read as Running; nothing is started/stopped.
- Settings shows a read-only services table with Refresh; a failed WU scan appends the service summary to the tab log.

**Batch uninstall** (2026-10-29, roadmap batch 19):

- `windows_updater.uninstall_updates()` loops KBs, keeps every `InstallResult`, checks cancellation between items, and never interrupts an uninstaller in flight. The History table is ExtendedSelection; only succeeded KB installations are offered. One confirmation, ONE restore point for the batch, per-result ledger/timeline entries, a summary with up to eight failure reasons, and a re-scan when anything succeeded.

**Exclusion import/export** (2026-10-29, roadmap batch 20):

- `core.blocklist.export_json()` / `import_json()` move the full exclusion entries (pattern, reason, origin, dates, author) as a versioned JSON file. Malformed JSON, non-lists and all-invalid payloads raise a readable `ValueError`; a bare list is accepted.
- The exclusions editor has Export... and Import...; import asks merge (case-insensitive pattern update) / replace / cancel, persists, and records a timeline event.

**Store tab batch actions** (2026-10-29, roadmap batch 21):

- Store **Update All** upgrades every listed msstore offer through `store_update.update_apps()` (same operation lock, confirmation and optional restore point as Update Selected). **Export CSV** writes the list with the shared app-offer format; **Open in Store** searches by the selected app name. Buttons gate on selection/list/operation state.

**Unattended mode**: `python src/main.py --unattended --stages wu,winget,cleanup` — headless, no `QApplication`/`MainWindow`; calls `pythoncom.CoInitialize()` explicitly since there's no `COMWorker`/Qt event loop available. Requires admin — exits 1 immediately if not elevated. The Settings tab's "Create/Update Task" button wires this into Task Scheduler as `WinClientTool_UnattendedMaintenance` (`/rl HIGHEST`, `/sc DAILY /mo <N>`). The older winget-only `WinClientTool_UpdateCheck` task (`_save_legacy`) is kept as-is for existing users — don't merge it into the new one.

**Worker tracking**: every tab here is a `QWidget` (not `BaseModule`) with its own `self._workers: list` and `_cancel_all()`, per the general widget-subclass rule below. `UpdatesModule.on_stop()` calls `_cancel_all()` on all four stateful tabs explicitly — `BaseModule.cancel_all_workers()` only covers workers created directly on the module itself, not on child tab widgets. **`on_deactivate()` cancels nothing** (2026-10-19): a cancel reached winget as `taskkill /T /F` mid-install. `install_update` never kills a running upgrade; Stop takes effect before the next package. Driver Manager's `on_deactivate` is the same, so a driver install's result (undo token, history) still lands.

### Monitor Control (`src/modules/monitor_control/`)

One tab (`ModuleGroup.SYSTEM`, `requires_admin` with `read_only_unelevated`)
over the displays: topology, refresh rates, the four Win+P arrangements,
connect/disconnect, DDC/CI brightness/contrast/input, the audio a monitor
carries, and saved display profiles. Only `monitor_module.py`,
`_arrangement_canvas.py` and `_screen_overlay.py` import Qt — the same split
`scan/`+`store/` keep in TreeSize, which is why the engines (`display_config`,
`display_modes`, `monitor_identity`, `display_audio`, `ddc`, `profiles`,
`window_layout`, `window_census`, `view_model`) run 330+ tests with no
display attached.

**`QueryDisplayConfig` is the only source of truth for display state.** The
obvious alternatives both lie, and both were measured lying on this machine:
`WmiMonitorID.Active` is `True` for every monitor with a valid EDID,
including one connected and switched off (reported 3 active where 2 were on
the desktop), and `Win32_VideoController.CurrentRefreshRate` reports per
ADAPTER, not per display — 60 Hz for a card driving panels at two different
rates.

**Every change goes through `_apply_guard`**: snapshot, apply, then a
15-second countdown that puts it back unless someone confirms. The failure
being designed around is a mode the monitor cannot show — the screen goes
dark and the control that would undo it is on that screen — so doing nothing
has to be the safe answer, and doing nothing reverts.

Rules here, each one measured:

- **A `MonitorView` is paired to a DDC handle by GDI device name, never by
  description.** `GetMonitorInfoW`'s `szDevice` matches `view.device_name`
  exactly and one-to-one. `find_monitor(monitors, view.name)` cannot work:
  Windows calls the Gigabyte here "Generic PnP Monitor" while its view is
  named "MO27Q28G". Use `find_monitor_for_device` / `probe_device` /
  `set_*_for_device`.
- **A `PhysicalMonitor` handle must not outlive its `open_monitors()`
  block.** `probe_device` returns a capability with `monitor=None` for that
  reason; a tab refreshing on a timer would otherwise call into memory
  `DestroyPhysicalMonitors` already took back. Every write re-finds its
  monitor.
- **A DDC write costs ~0.28s and a re-probe ~1.5s**, and `build_views()` is
  ~3.4s for three monitors. So writes run on a worker, fire on
  `sliderReleased` (never `valueChanged`), and the card is NEVER re-probed
  after a write — `WriteResult` already carries the applied value and
  whether the read-back agreed. Report `verified` as three outcomes: False
  means the monitor took the call and ignored it, None means the read-back
  itself was refused.
- **Sliders run over the monitor's OWN maximum**, never an assumed 0..100,
  and a maximum of 0 is refused upstream rather than shown as a range.
- **Input source needs the countdown and brightness/contrast do not** — the
  slider that undoes those stays on screen. The input confirm must land on a
  screen OTHER than the one being switched
  (`choose_confirm_screen_avoiding`): the GPU is still driving that panel so
  Qt still lists it, while it is showing another machine. **Qt names screens
  by MODEL** (`S2719DGF`), not by device path, so match a view to a QScreen
  by name with a geometry fallback.
- **`0x10000000` in an audio endpoint's `DeviceState` is `DEVICE_STATE_HIDDEN`**,
  the flag `IPolicyConfig::SetEndpointVisibility` toggles — measured, six
  round trips (2026-09-04: hide → re-read → show → re-read, three times,
  S_OK every call, back to the starting value, on an active endpoint that
  was not the default output). It leaves the endpoint ACTIVE and merely
  invisible, so `state` cannot answer "is this on?" and `is_hidden()` is a
  separate question. `IPolicyConfig` needs the full
  `{0.0.0.00000000}.{guid}` id; the registry enumerates by the trailing
  guid alone. **The call is at vtable index 14, not 12** — index 12 is
  `SetPropertyValue(PCWSTR, const PROPERTYKEY&, PROPVARIANT*)`, and passing
  a string + an int where a `PROPERTYKEY*` is expected is a real
  memory-corruption risk, not just a logic error; `display_audio.py` picks
  14 or 13 (the Vista-interface fallback shifts every index after
  `ResetDeviceFormat` down by one) based on which `CoCreateInstance` call
  actually succeeded, never a hardcoded number. Audio `DeviceState` also
  carries other undocumented high bits beyond this one — mask the
  documented bits, never compare equal — and endpoint→monitor matching is
  by name, where **duplicate names are real** ("2 - MO27Q28G" ACTIVE
  alongside "4 - MO27Q28G" NOTPRESENT), so matching narrows by state and
  reports genuine ambiguity rather than guessing. The round trip above was
  a one-off manual session, not a reusable tool — see
  `tools/monitor_audio_visibility_check.py`.
- **`\\.\DISPLAYn` names are NOT STABLE, and neither are mode lists.**
  Measured inside one session: DISPLAY1 and DISPLAY2 swapped (226
  modes/primary became 117/not-primary) while the CCD targets did not move
  at all, and a 1440p panel's refresh ceiling fell from 280 Hz to 120 Hz — a
  link renegotiating to less bandwidth. Key everything on the CCD target or
  the EDID, resolve the GDI name at the moment you need it, and never write
  a test that pins a device name, a mode count or a refresh rate.
  `modeInfoIdx` is only meaningful on an ACTIVE path — inactive paths carry
  the `0xFFFFFFFF` marker, and some carry a valid-looking index pointing at
  ANOTHER display's mode, so resolving it blindly gives a switched-off
  monitor someone else's resolution. Active/inactive is a property of a
  TARGET, not a path — a target can appear on several source paths with
  some active and some not; aggregate per target.
  `DISPLAYCONFIG_MODE_INFO_TYPE` is SOURCE=1, TARGET=2 — inverted, a
  target's 64-bit `pixelRate` reads as a source's width. "Best mode" means
  the panel's NATIVE resolution at its highest refresh, not the largest
  mode enumerated — AMD VSR offers 3840x2160 on a 1440p panel, which is
  both softer and slower than the glass can do; native comes from the EDID
  preferred timing.
- **DDC/CI: not every monitor answers**, so `probe()` records `responded`
  with a reason and a mute monitor gets no control rather than a dead
  slider. Input source (0x60) is an ENUMERATION — offer only values the
  capabilities string claims, and verify a write against the **low byte
  only**, because panels mirror the value into the high byte (a Dell
  reports DisplayPort-1 as `0x0F0F`) and a whole-word comparison calls a
  successful switch "ignored". Physical monitor handles must go back
  through `DestroyPhysicalMonitors`.
- **A profile's identity is the EDID, never `\\.\DISPLAYn`** — that is a
  position in a list, and the CCD target id and the device-path UID are both
  the adapter output, not the panel. The manufacturer id at EDID bytes 8-9 is
  **big**-endian and the product code at 10-11 is **little**-endian.
- **EDID descriptor strings are not always newline-terminated.** The
  Gigabyte here fills all 13 bytes and ends with `\x00`, where the spec says
  0x0A padded with 0x20. `str.strip()` does not remove NUL, so the serial
  carried one into the identity key, into profile JSON and into every
  comparison. Terminate on both, and drop control characters.
- **Window layout replays `SetWindowPlacement`, never `MoveWindow`.** A
  maximised window has two rectangles — the screen one and the one it
  returns to — and only `WINDOWPLACEMENT` carries both plus `showCmd`.
  `MoveWindow` takes one rect and no state, so there is no rect that makes
  it correct. Snapped windows are the same problem: Windows records no
  "snapped" flag, and the only signal is `rcNormalPosition` disagreeing with
  the on-screen rect.
- **A capture costs ~4ms, but a capture taken AFTER a topology change is
  worthless** — Windows has already piled the windows onto the surviving
  display. `monitor_module._topology_changed` is what keeps the screen
  signals' refresh from overwriting the only good record.
- **Connect/disconnect skip the revert countdown entirely.** `_do_toggle_monitor`
  calls `dw.set_target_active` directly, not through `_guarded`. Both directions
  are safe without one: connecting only adds a display, and
  `can_set_target_active` already refuses the one unsafe disconnect (turning
  off the last active display) before the write runs — Windows reassigns
  primary to the survivor on its own when the one turned off was primary
  (measured). The countdown is friction with nothing behind it for a change
  that can never leave a screen with no way back — same reasoning as
  brightness/contrast.
- **`SetDisplayConfig(0, NULL, ..., SDC_TOPOLOGY_EXTEND)` can get stuck
  refusing ERROR_INVALID_PARAMETER, and `DisplaySwitch.exe` — what Win+P
  itself invokes — refuses identically.** Measured 2026-09-04: heavy CCD
  churn (repeated mode/topology changes, DDC probes) left one target cloned
  onto the same VidPn source as another rather than extended, and neither
  the auto-topology flag nor the OS's own Win+P recovery could resolve it.
  `set_target_active`'s `active=True` path is partly why — it flips
  `PATH_ACTIVE` on the FIRST matching path entry for a target id, which can
  be the same source another target already occupies, silently re-cloning
  rather than extending. GDI (`EnumDisplayMonitors`) is the ground truth for
  what is actually on screen when CCD's story stops matching it — a target
  CCD reports `active=True` can still be invisible. No further blind CCD
  writes fixed it once wedged; it needed the hardware itself power-cycled.
  Worth remembering before trusting `active: True` from `dc.query()` alone.
- **A monitor's CCD target id is not stable across the session.** The
  Gigabyte here has been seen as `520` and later `67109384` (`0x04000208`)
  for the same physical panel, with no user action beyond ordinary topology
  changes. Never cache a target id across a refresh; `view_model.build_views()`
  already re-reads it every time for exactly this reason.
- **Dragging a monitor writes the WHOLE layout, through CCD, in one call**
  (`display_config.apply_source_positions`, via `display_writes.set_layout`
  keyed by target id). Two things measured 2026-09-24: staging a lone
  monitor's position with `ChangeDisplaySettingsEx` is `DISP_CHANGE_FAILED`
  the moment the half-moved layout has a gap or no display at the origin, so
  the per-device route can only nudge; and `SDC_USE_SUPPLIED_DISPLAY_CONFIG |
  SDC_NO_OPTIMIZATION` is `ERROR_INVALID_PARAMETER` even on an UNCHANGED layout
  where `... | SDC_ALLOW_CHANGES` validates. The primary is at (0,0) by
  definition, so dragging it sideways means `normalise_to_primary` shifts
  everyone else the other way. A drop on another monitor is pushed to its
  nearest free side (`resolve_overlaps`), and the snap reach is in ON-SCREEN
  pixels -- the map is ~1/30 scale, so the old 32 desktop pixels was one canvas
  pixel and the drag felt twitchy. A click that ends where it began emits
  nothing: every `moved` is a visible flicker.
- **A refused read is never an answer.** `MonitorIdentity.identified` False,
  `DdcCapability.responded` False, `audio_hidden` None and
  `WriteResult.verified` None all mean "we could not find out", and none of
  them is collapsed into a value. `can_apply` refuses **by name**.
- **`GET_ADVANCED_COLOR_INFO` only answers for a target that is part of the
  CURRENTLY APPLIED topology** (`monitor_identity.advanced_color_info`,
  2026-09-28). Measured here: the one active target answered `ERROR_SUCCESS`
  with every bit 0 (SDR, no HDR reported); the two other targets present on
  the machine but not part of the applied path both answered
  `ERROR_GEN_FAILURE` for the identical call — a refusal, reported as `None`,
  never as "not supported". `MonitorView.hdr` is only ever populated for an
  active view. The card also flags `wide_color_enforced` while HDR is off —
  a real, undocumented-by-Microsoft cause of "colours look oversaturated"
  that has nothing to do with any monitor setting.

Harnesses, all read-only unless told otherwise: `tools/monitor_control_check.py`
(what the hardware says) and `tools/monitor_revert_check.py` (the countdown
against a real display).

### Thermal Control (`src/modules/thermal_control/`)

Every temperature, fan and fan header, and fan curves on the headers
(2026-10-09). `requires_admin` + `read_only_unelevated`: unelevated it shows
GPU temperatures only and says why. Qt-free `engine/` (model, gpu_kmt,
lhm_bridge, curves, controller, view) is tested with no hardware; only
`thermal_module.py`, `thermal_service.py` and `curve_editor.py` import Qt.

- **CPU, motherboard and fan headers come from LibreHardwareMonitor 0.9.6**
  (`vendor/lhm`, library only, MPL-2.0) on .NET Framework 4.8 via
  `pythonnet`, over the **PawnIO** kernel driver (`winget install
  namazso.PawnIO`; not bundled). Needs ELEVATION. `vendor/lhm` is in
  `get_datas`; without it the frozen build silently falls back to GPU-only.
- **Unelevated, LHM reports a refused read as 0.0** (Tctl read 0.0).
  `clean_value` turns a 0.0 temperature into `None`.
- **LHM has no sensors for the RX 7900 XTX.** GPU temperature/fan come from
  `D3DKMTQueryAdapterInfo(ADAPTERPERFDATA)` -- Task Manager's source, no
  admin. Sensor ids are name-based: adapter LUIDs change every boot.
- **GPU fan curves use the ADLX copy that matches the CARD'S driver**
  (`engine/adlx.py`). System32's `amdadlx64.dll` (from the iGPU's current
  32.0.21036.18 driver) cannot see the 7900 XTX, which the user keeps on the
  2022 driver 31.0.14000.58004 on purpose (newer ones crash games here). That
  driver's own package (`DriverStore\FileRepositoryΆ350.inf_*\B386336`)
  carries ADLX 1.0.4.19, which can: 5 points, 23-100 %, 25-100 C. Chosen by
  matching the package `.inf` `DriverVer`; its own `atiadlxx.dll` is loaded
  first and only ONE copy is ever loaded per process. Writes need NO
  elevation and are verified by read-back; the curve lives in GPU firmware
  (no tick, survives the app closing). "Back to factory" uses AMD's
  `ResetToFactory` only if the GPU was at factory before the first write
  (that resets ALL tuning); otherwise it restores the curve it found.
  NEVER tell the user to update the AMD driver to get this.
- **The atexit net must not depend on Qt**: Qt has destroyed the service's
  timer by then, and an unguarded `timer.stop()` raised before the fans were
  handed back.
- **NVMe "Warning/Critical Temperature" are limits, not readings** --
  `view.is_limit`; never a row, never a curve source.
- **A crash leaves a header stuck at its last duty, and a new process's
  `SetDefault()` does NOT fix it**: LHM captures the BIOS mode
  (`Nct677X._initialFanControlMode`) only in memory on first write, so the
  next process "restores" the stuck manual state. The controller writes the
  captured mode/PWM into `fan_control_active.json`, and `recover()` puts
  them back via reflection before `RestoreDefaultFanControl`. BIOS
  automatic mode on the X870E Taichi's NCT6799D is `0x40` (SmartFan IV).
  Verified: crash left ch0 at 0x00/PWM 249, recovery -> 0x40.
- **Curve safety lives in `curves.py`**: never slower as it gets hotter
  (rejected), floor 20% / pumps 70%, >= critical or a lost sensor -> 100%,
  down 3%/tick with hysteresis. `ThermalService` is owned by the module (curves
  run with the tab closed), recovers BEFORE loading curves, and hands every
  header back on exit plus an `atexit` net; tick and shutdown share a lock.
- **Identify = CPU / GPU / Case cards (`fan_groups_bar.py`), 20 s at 100%**
  (2026-10-10). 5 s sounded like nothing: measured, the CPU fans need ~5 s to
  climb (1,106 -> 1,751 RPM) and the RX 7900 XTX ~6 s (696 -> 3,600). A
  header's group defaults from its name (CPU/pump -> CPU, chassis -> Case) and
  can be moved (`modules.thermal_control.fan_groups`). The AIO Pump header is
  already 100% under the BIOS, and all four Chassis headers read 0 RPM here --
  the cards say so rather than staying silent. GPU Identify = Zero RPM off +
  a flat curve at the top of the range; `gpu_identify_restore` is written
  BEFORE the write and the GPU put back (factory reset if it was at factory,
  else its own curve + Zero RPM) at the end, at shutdown, or at the next
  start after a crash. The Identify is armed before the write job starts, and
  `_reapply_saved` skips a GPU under Identify -- otherwise the job's own
  read-back undoes it. `tools/thermal_identify_check.py` drives it for real.
- Test any write on a header with NOTHING connected (0 RPM) -- five of eight
  here -- via `tools/thermal_control_check.py --roundtrip`; `--spin connected`
  is the physical check (RPM, not duty read-back). Elevated runs go
  through a `.ps1` wrapper that writes its own log.

### Driver Manager (`src/modules/driver_manager/`)

**`DriverModule` is split over `_dm_updates.py` and `_dm_tools.py` mixins**
(2026-12-05). They reach every name of `driver_module` as `_dm.<name>` at call
time, because tests monkeypatch `driver_module.is_admin`, `.provider_for`,
`.rollback_one`, `.QMessageBox`... -- a direct import in a mixin would not see
the patch. Keep that when moving more methods out.

Read, export, and (as of this pass) per-package uninstall for installed
drivers. `requires_admin = False` — reading and exporting need no
elevation; only `pnputil /delete-driver` and a backup to a
permission-restricted folder do.

- **The table must not be sorting while it is filled** (`_populate` turns
  sorting off around `_fill_rows` and back on once). With sorting on, setting a
  row's first cell re-sorts, the row moves, and the rest of its cells land on
  another row: measured 2026-09-24, 238 of 338 rows showed another device's
  version/publisher or nothing. Any `QTableWidget` with `setSortingEnabled(True)`
  has this trap; `test_driver_table_row_integrity.py` compares every row to its
  own driver.
- **`Get-CimInstance` returns `DriverDate` as a `[datetime]`**, not the
  `"20240115000000.000000-000"` string `Get-WmiObject` gives. The reader tested
  only for a string (`.Length`), so all 327 dates were blank and the Old flag
  could never fire. **"Old" is only for vendor-installed (`oem##.inf`) drivers**:
  inbox drivers are dated 2006 and are refreshed by Windows Update, and flagging
  them marked 298 of 327 rows. On the real machine that leaves 7, including the
  RX 7900 XTX on a 2022 driver.
- **The table groups devices that run the same driver** (`driver_grouping.py`,
  the "Group identical drivers" checkbox, on by default): 327 devices are 119
  rows here, `AMD Processor  ×32` being one. "Same" means name, class, version,
  date, publisher, INF, signed state AND error code all match -- a device with
  an error is never folded into healthy ones, and two versions of one driver stay
  two rows. A grouped row carries its representative's `device_id` in
  `UserRole` (so every row-level action resolves as before) and the whole
  `DriverGroup` in `UserRole + 1` (double-click opens `DriverInstancesDialog`;
  the CSV export lists every member; the Update Status refresh matches any
  member). The name cell has a `×N` suffix, so take the device name from the
  resolved `DriverInfo`, never from the cell text. Filters apply to devices
  BEFORE grouping.
- **The Provider column treats Windows' `(Standard ...)` manufacturer strings
  as Microsoft** -- 170 inbox rows were labelled Third-Party.
- **`Win32_PnPSignedDriver` only lists devices that HAVE a driver.** A
  device Windows found none for at all — the yellow-bang case — needed a
  second `Win32_PnPEntity` query merged in, or "Driver Manager" never
  showed the machine's actual problem devices.
- **Only an `oem##.inf`-published package can be `pnputil
  /delete-driver`'d.** An inbox driver (`usb.inf`, `hidclass.inf`, ...) has
  no OEM number and nothing to remove this way — offer the action only
  when `published_name_for()` resolves one, never guess.
- **Roll-back-to-previous-version is routed to Device Manager, not
  implemented here.** It needs the previous driver package still cached,
  which this app does not track; Windows itself can check.
- **A driver's signed/unsigned flag is what Windows' own catalog metadata
  claims, not an independent Authenticode check.** Driver signing is
  catalog-based (`.cat` files against a whole package), which is a
  different question than `core/procengine/signatures.py`'s
  single-PE-file check answers — labeled "(as reported by Windows)"
  rather than built as something it is not.
- **One 90-second WMI call for every driver dies with zero partial
  results on a timeout.** Chunked by device class instead, each with its
  own shorter timeout, so a slow class costs that class, not the whole
  refresh.
- **Deduping the chunked merge by `device_name` alone silently collapsed
  distinct devices sharing a generic name.** Windows commonly reports
  several physical devices under an identical string (multiple "USB Root
  Hub" entries, several "Generic PnP Monitor"s) — keys on `device_id` (the
  PNP device instance id, a real per-device unique string) instead,
  falling back to name only for the rare device that reports none.
- **`store_folder_for()` returns a bare FileRepository folder NAME, never a
  path** (e.g. `"amdgpio2.inf_amd64_e3ba65168b9dbb29"`), and the real
  `.inf` file inside that folder is the vendor's OWN original filename
  (`amdgpio2.inf`), never the OEM published name (`oem12.inf`) that
  addresses the package as a whole — `pnputil` uses the published name for
  listing/deleting a package, not as a literal filename on disk. Building
  an install path by joining the published name straight onto the folder
  name (skipping `file_repository()` and never listing the folder for the
  real `.inf`) resolves to a file that can never exist; this got a
  dedicated task review through undetected (Finding C1, final review).
- **A per-device power-management toggle (Phase 1 Tasks 7/10) was
  attempted and deferred**, not implemented: the assumed `PnPCapabilities`
  registry mechanism was contradicted by real evidence on this machine —
  real inbox driver INFs use values `1` and `0x120`, not a clean binary
  pair a toggle could flip. See
  `docs/superpowers/specs/2026-09-10-driver-manager-phase1-design.md` for
  the full reasoning.
- **A real vendor package's LIGHT install can bundle dozens of unrelated
  .inf/.sys pairs, and the right one does not necessarily share a
  directory OR a filename stem with its own driver binary.** AMD's real
  Adrenalin package (verified 930MB, 7z-extractable) ships 41 .inf files
  (GPU, audio, camera, NPU, chipset...) — the GPU's own `u0203731.inf`
  has NO .sys next to it at all; `amdkmdag.sys` sits one level below, in
  `.\B026470\`, referenced only inside the INF's `[SourceDisksNames]`
  section (a normal, spec-legal layout `pnputil` resolves on its own).
  `pipeline._find_inf_with_sys`'s directory-proximity heuristic (built
  and only ever tested against NVIDIA's simpler single-purpose package)
  would have silently picked some OTHER component's .inf/.sys pair
  instead and called it a successful GPU driver update.
  `pipeline._find_inf_for_device` fixes this by matching each candidate
  .inf's own CONTENT against the device's real PCI VEN&DEV id — the same
  fact Windows itself matches on — and runs FIRST, falling back to the
  old layout heuristic only when hardware_id has no PCI token or nothing
  in the package names it.
- **`drivers.amd.com` requires a `Referer` header naming any amd.com
  page, or it 302s to a "Download Incomplete" page instead of serving
  the real file** — confirmed live, both with the exact referring page
  and with a bare `"https://www.amd.com/"`. NVIDIA's CDN has not been
  observed to need this. `pipeline.download_and_verify`'s new
  `extra_headers` parameter (read from the optional
  `VendorProvider.download_headers` attribute, via
  `getattr(provider, "download_headers", None)` at every call site) is
  what carries this — omitted entirely when a provider doesn't declare
  it, so `_download_file`'s original 2-arg call shape, and every NVIDIA
  test mocking it that way, still works unmodified.
- **AMD publishes no public driver API** (unlike NVIDIA's
  lookupValueSearch/AjaxDriverService pair) — `amd_provider.py` instead
  CONSTRUCTS a per-model product-page URL from the device name
  (`radeon-rx-<NNNN>-series/amd-radeon-rx-<model>.html`), verified live
  across 5 real models spanning RX 5000–9000 series, and scrapes the
  "WHQL Recommended" build's link from that page. No hardcoded
  per-model slug table. A device with no RX model number in its name
  (an APU's integrated GPU, e.g. "AMD Radeon(TM) Graphics") has no
  product page this scheme can reach — `check_for_update` returns `None`
  honestly rather than guessing a URL.
- **7-Zip is not installed on this real machine at all** (checked both
  `Program Files` locations `_find_7zip()` looks in) — `install_light`
  therefore fails outright, honestly, with "7-Zip could not extract it",
  for EVERY vendor, until 7-Zip is installed separately. This is a
  pre-existing, repo-wide dependency (`cbs_module.py`'s CBS-log cab
  extraction relies on the same system install), not something new to
  vendor updates — worth knowing before assuming LIGHT install is
  broken when it's really just this.
- **`realtek_provider.py` is real and live-verified, but never attempts a
  download.** Realtek's category-listing pages (`cate_id=584` PCIe,
  `585` USB — one page per controller FAMILY, not per exact chip) are
  plain server-rendered HTML with real version/date data. The actual
  file (`/Download/ToDownload?...`) requires solving a CAPTCHA
  unconditionally — confirmed live with a real cookie jar and referer,
  still gated. This app does not automate around that (same judgment as
  ASRock's bot-protection below). `provider.UpdateInfo.manual_download_only`
  exists for exactly this: true means the UI shows an informational
  "here's the real version, go get it yourself" message with a genuine
  clickable link and skips LIGHT/FULL entirely, rather than attempting a
  download guaranteed to fail signature verification.
- **A vendor id identifies the COMPANY, not a product line — gate the
  PROVIDER on device type too.** 0x0BDA (Realtek's USB-IF id) also
  turned up on several real "Generic USB Hub" entries on this machine
  (Realtek makes hub controller chips, unrelated to networking) —
  `realtek_provider.py` was routing them to NIC download pages and
  claiming a fake update, caught by re-running
  `tools/driver_vendor_update_check.py` after wiring the USB id in.
  Fixed by gating on `driver.driver_class == "NET"` before anything
  else. `vendor_id.py` recognizing a vendor and a provider deciding it
  applies to a specific device are two different questions.
- **USB vendor ids are a separate registry from PCI-SIG's — a real gap a
  prior pass of `vendor_id.py` left half-fixed.** `_USB_VENDOR_IDS` is
  its own table, matched only against a `USB\` prefix, confirmed against
  real devices for Realtek (`0x0BDA`), MediaTek (`0x0E8D` — a DIFFERENT
  id than MediaTek's own PCI one, `0x14C3`), Razer (`0x1532`), and Lenovo
  (`0x17EF`, for a Lenovo-branded USB accessory whose WMI `publisher`
  field says "SunplusIT" — the OEM chip maker, not the real distribution
  channel).
- **A full real-machine vendor sweep found three more real, verified dead
  ends — not left unexplored, checked and ruled out:**
  - **ASRock's own support site** (the motherboard vendor, for
    chipset/network re-hosts) sits behind Incapsula bot-protection and
    returns a JS challenge page to a plain HTTP fetch, not real content.
  - **Lenovo's driver-detail/download pages return 403 Access Denied**
    (bot-blocked) even though the general product page loads fine —
    confirmed for a real "Lenovo 500 IR Camera" accessory on this
    machine.
  - **MediaTek has no official consumer driver portal at all** for the
    RZ717 WiFi7/Bluetooth combo — every source found is an unofficial
    third-party aggregator (DriverPack, Treexy, station-drivers);
    pointing an auto-installer at one would be a real trust/security
    downgrade versus every other provider here, so this was deliberately
    left unadapted rather than reached for anyway.
- **Not every recognized vendor gets (or needs) a provider, because not
  every device has a "driver update" to check for at all** — confirmed,
  not assumed, for three more real devices this sweep found:
  - **Razer Naga Pro** (`USB\VID_1532`): Windows' own generic HID driver
    is what's installed and it's already correct/complete for a mouse.
    Razer discontinued discrete per-model driver packages after 2019;
    updates now route through Synapse's own closed, undocumented,
    app-only channel with no public API to hook into.
  - **SteelSeries GG Component Device** (`SWC\VEN_SSGG&IID_0100`): not a
    physical device at all — a software placeholder their own GG app
    registers itself under. Recognized via the device-name fallback
    (there is no PCI/USB id to read), but there is nothing for a
    provider to check.
  - **Dell/LG monitors** (`MONITOR\DELD0E6`, `MONITOR\GSM59F1`,
    version `1.0.0.0` on both): standard EDID-derived Monitor.inf
    entries, not a downloadable-driver scenario — monitors don't have
    "drivers" in the sense this feature operates on at all (this is
    `monitor_control/`'s territory: firmware/DDC, not a driver package).
    Deliberately NOT added to `vendor_id.py` — recognizing them would
    imply a driver-update concept that doesn't apply here.
- **`windows_update_driver_check.py` — a genuinely vendor-agnostic
  check, and the real answer for "regardless of the PC".** Every other
  provider here is built against ONE company's own site; this one uses
  Windows Update's OWN driver channel instead (`IWindowsDriverUpdate`'s
  `DriverHardwareID`/`DriverManufacturer`/`DriverClass` — a real,
  documented WUA COM interface present since Windows XP/2000, matched
  against a device's own `hardware_id` by prefix either direction).
  Built specifically because **intel.com's entire download-center site
  is broadly Akamai-blocked** — even its homepage 403s to a non-browser
  request (confirmed live 2026-09-14), a stronger block than ASRock's,
  Lenovo's, or any other vendor site hit so far (those blocked only
  specific pages, not the whole domain). This isn't a workaround: Intel
  itself distributes most consumer graphics/WiFi/chipset driver updates
  through Windows Update rather than direct downloads. The actual
  install reuses `modules.updates.windows_updater.install_updates_iter`
  verbatim (already-shipped, already-tested code) rather than
  duplicating WUA download/install/EULA logic a second time. **Not
  empirically tested end to end** — this dev machine has zero pending
  updates of any kind right now (confirmed live, both a plain search
  and a `Type='Driver'` one return 0 results), so there is nothing real
  to install-test against; the search mechanism and property access are
  real and documented, not guessed.
- **Windows' own downloadmirror.intel.com (Amazon S3/CloudFront) has NO
  bot protection at all** — only `www.intel.com` itself does. Confirmed
  live: a real Intel release-notes file on that CDN returned a clean
  200 with real content. Not currently usable as a discovery mechanism
  (still need `www.intel.com`'s blocked pages to learn the right
  download ID per device), but worth remembering if a different
  discovery path is ever found — the FILE hosting itself is not the
  obstacle.

### Dashboard Overview / Processes (`src/modules/dashboard/`)

Both panes were reworked 2026-09-25. Qt-free logic is split from widgets, as
elsewhere: `overview_health.py` (findings engine), `process_view.py` (extra
columns, filter chips, badges, detail text) are testable headless;
`overview_widgets.py` and `processes_tab.py` are the Qt side.

- **Overview's "Needs attention" is computed, and a refused read is an
  `unknown` finding, never silence.** Checks run on a Worker, at most once a
  minute (`FINDINGS_EVERY_S`), not on every refresh tick; `wevtutil` for the
  event log costs real time. It is now a `COMWorker`, because patch compliance
  reads Windows Update history over COM (`judge_patch`, from `patch_status`):
  last monthly security update and its age (warning past
  `STALE_SECURITY_DAYS`), plus unresolved WU failures with their HRESULT. A
  refused history read is UNKNOWN, never "up to date".
- **Processes' extra columns are hidden by default** (only User shows) and the
  choice persists in `modules.dashboard.process_columns`. Values we were refused
  are blank, never guessed.
- **`_rebuild` blocks tree signals.** `tree.clear()` fires selection-changed,
  which blanked the detail panel every second; one `_selection_changed()` runs
  after the tree is whole again.
- **The Name column is Interactive, not Stretch** -- a stretched one is squeezed
  to ~100px the moment Path/Command line are shown.

### Dashboard tmog-parity tabs (`src/modules/dashboard/`)

Added 2026-09-25 to match the feature list at tmog.org: Connections, System
Info, Installed Apps, Disk Space, Power & Freq, Benchmarks, Flight Recorder,
Energy, Thermals, plus a Network column in Processes, phosphor themes and a
self-usage line on Overview. Each has a Qt-free engine (`connections.py`,
`sysinfo.py`, `installed_apps.py`, `folder_sizes.py`, `power.py`,
`topology.py`, `benchmarks.py`, `flight_recorder.py`, `energy.py`,
`thermal.py`, `net_trace.py`, `pdh_util.py`, `recycle_watch.py`) tested
headless and a `*_tab.py`; `tab_base.py`'s `DashTab`/`DashModule` is the shared
plumbing. Every one is in `HIDDEN_IMPORTS`.

- **Some of tmog's readings do not exist on Windows, and the tabs say so
  instead of estimating.** Thermals: this ASRock board publishes no ACPI
  thermal zones (`Thermal Zone Information` counter and `MSAcpi_ThermalZoneTemperature`
  both empty), so the tab reports that plainly and shows the real throttle
  signals (Windows' per-core MHz LIMIT, effective/nominal clock). Energy:
  package/core power is REAL (the `Energy Meter` RAPL counters, milliwatts);
  per-process energy is NOT measurable, so it is labelled "~" / "ESTIMATED"
  (share of CPU time x package power).
- **`CallNtPowerInformation` reports the nominal clock and never boosts** --
  4300 MHz flat while the CPU ran 5200. Effective clock =
  nominal x `\Processor Information(0,n)\% Processor Performance` (PDH).
- **Per-process network needs an ETW kernel trace, which needs admin**
  (`net_trace.py`, via `pywintrace`, now in requirements.txt). Unelevated it
  refuses with the reason. A trace session outlives the process, so `start()`
  first stops any stale session by NAME, `stop()` is on `atexit`, and the
  Processes tab stops it whenever the tab is left. Events arrive ~2 s behind
  the traffic (buffering, measured) and loopback is not reliably traced; the
  live test only runs elevated (`tests/test_net_trace.py`, skipped otherwise).
- **A PID is not an identity.** `recycle_watch.py` keys on (PID, creation
  time) and reports reuse; Windows recycles PIDs.
- **The phosphor themes are `dark.qss` recoloured at load** (`core/phosphor.py`),
  not extra stylesheets, so a new dark rule is themed for free. Their palettes
  join `SEMANTIC_PALETTES`/`CHROME_PALETTES` and the contrast tests cover all six.
- **Flight Recorder keeps recording when you leave the tab** (its `stop()` only
  pauses playback); `FlightModule.on_stop` finalises it at shutdown. Traces are
  JSON Lines and (v2, 2026-10-09) every sample is APPENDED as it is taken --
  v1 kept the whole recording in memory until Stop, so a crash lost it all.
  A reading that was not taken is stored as `None` and drawn as a gap, never 0
  (v1 wrote `mhz or 0.0`). Each sample carries the top processes by CPU,
  memory, GPU and disk (`procs`) and programs first seen mid-recording (`new`);
  `flight_sources.LiveSources` builds them from the readers other tabs use.
  The opt-in rolling history (`HistoryService`, config
  `modules.dashboard.flight.history`) is owned by `FlightModule`, not the tab,
  so it records from app start; one file per day under `flight/history/`,
  `prune_history` deletes only `history-YYYYMMDD-*.trace` older than 7 days.
- **Benchmarks read the disk unbuffered** (`FILE_FLAG_NO_BUFFERING` into a
  page-aligned `mmap` buffer) so the figure is the disk, not the cache; write is
  `fsync`ed; the temp file is removed in a `finally`.

### Audio output hotkeys (`src/core/audio_switch.py`)

Ctrl+1..Ctrl+9 make the 1st..9th active sound output the default, Ctrl+0 the
10th (`MainWindow._switch_audio_output`; Tools > Audio outputs... arranges the
order, saved as `audio.output_order`). Built on `display_audio.set_default_endpoint`
(`IPolicyConfig::SetDefaultEndpoint`, vtable 13, Vista layout 12, all three
roles) and verified live 2026-09-25: switch, read back, restore.

- **A switch is only "done" once the default is READ BACK.** S_OK is not proof;
  the status bar says "read back" when Windows accepted and did not comply.
- **Numbers close up over unplugged devices**, so Ctrl+2 is always the second
  device that is actually present. Order = the user's, then alphabetical.
- **`set_default_endpoint` refuses without `user_requested=True`.** It
  re-routes every app's sound; only a person's keypress or click may call it.
- **Firewall Rules' text-size reset moved from Ctrl+0 to Ctrl+Alt+0.** Two
  matching shortcuts (window + widget) are ambiguous in Qt and neither fires.

### Sysadmin upgrades to the other tabs (2026-09-26)

Seven parallel passes gave the remaining modules the same treatment as the
Dashboard: a Qt-free engine, chips with live counts, search, a detail panel,
computed findings that state their evidence, and honest "could not read".
Measured facts and traps found on the real machine, by area:

**Network Health** (`network_diagnostics/network_health*.py`, `dns_client.py`,
`ping_stats.py`, `network_fixes.py`): APIPA and default routes count only on
adapters that are UP (five disconnected adapters here carry 169.254.x.x). A VPN's
`0.0.0.0/1` + `128.0.0.0/1` routes are invisible to a default-route check; the
path-MTU probe is what shows the VPN carries traffic. A missing hosts file means
no overrides, not "unreadable". `ipconfig`/`netsh` refuse while exiting 0, so
detect refusal from the text. A raw DNS reply for big TXT sets is UDP-truncated:
retry over TCP. Fixes are verified by read-back; Winsock reset is never
verifiable and says a restart is needed.

**Local Users / Certificates / Env Vars / Registry**: `NetUserEnum` `last_logon`
is a LOCAL record, 0 for Microsoft-account sign-ins, so "Never logged on" means
"no local record". `password_age` 0 = never set (see `format_password_age`).
SHA-1/MD5 on a self-signed cert in a Root store is not a risk (a trust anchor's own
signature is never validated); a weak KEY size still is. `SetValueEx` must keep
the existing registry type -- forcing REG_EXPAND_SZ silently retypes REG_SZ
variables. The old Registry Explorer search computed results and threw them away.

**Firewall / Shares / Remote / Hosts**: the firewall policy under
`HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`
is readable unelevated and matches `netsh` exactly (526 rules, ~0.1 s). Values are
pipe-separated; `Profile`, `LPort`, `RA4/RA6` repeat; no `Profile` = all profiles.
`@FirewallAPI.dll,-N` names resolve only via `SHLoadIndirectString` with a FULL dll
path. "Open inbound allow" must exclude program/service/package-bound rules and
non-TCP/UDP protocols (13 false highs otherwise); ICMP type is part of a rule's
identity. The old hosts Save rewrote the file from the table and DROPPED every
comment (and read prose comments as disabled entries); parsing is now lossless and
Save backs up, writes, reads back and auto-restores on mismatch. All `Get-Smb*`
cmdlets answer unelevated.

**Startup & Boot**: `core.procengine.signatures.verify_signature` checks only the
EMBEDDED signature, so catalog-signed Windows binaries (cmd, notepad, rundll32)
read "not signed" -- use `startup_manager/trust.py`, which asks the catalog and
takes the publisher from CompanyName. Task Scheduler command paths arrive with
doubled quotes. `bcdedit` refuses unelevated and exits non-zero, and the firmware
manager has its own `timeout` (the one that matters is under "Windows Boot
Manager"). Diagnostics-Performance/Operational (events 100-103) and Kernel-Boot 27
are readable unelevated. svchost impact is per SERVICE, not per exe. Enabled state
is byte 0 of the `StartupApproved` value (odd = disabled).
Persistence v2 (2026-10-15, `startup_manager/persistence.py`) adds WMI
event subscriptions, SilentProcessExit (`GlobalFlag` 0x200), Active Setup, Print
Monitors and Netsh helpers. Rules: Windows' own WMI pair (`SCM Event Log
Filter` + `SCM Event Log Consumer`, class `NTEventLogEventConsumer`) is
excluded by filter name AND consumer name AND class, case/quote-insensitive;
a `CommandLineEventConsumer` shows its `ExecutablePath`. For Active Setup,
Print Monitor and Netsh Helper (and SilentProcessExit) Windows' own entries are
dropped only when the file is SIGNED_CATALOG (an embedded signature can be any
vendor's) AND its realpath is inside System32/SysWOW64 AND every path-like
argument (env vars expanded, `/i:`-style switch names stripped, rundll32's
`,Entry` cut; a bare name resolves against the exe's folder) resolves by
realpath inside %SystemRoot% -- and a LOLBIN with any argument that is neither
a switch nor such a path is kept: `cmd.exe /c C:\Users\Public\payload.cmd` in
a StubPath is listed. NEVER by CompanyName (spoofable) and never by catalog
trust alone (a signed copy in a user-writable folder stays listed). Print
monitors resolve against System32 only; netsh helpers are read from both
registry views (WOW6432Node resolves against SysWOW64). Two legacy Windows
Active Setup stubs (`Themes Setup` /UserInstall, `Windows Desktop Update` U)
are dropped by exact (component GUID, StubPath), never by name, and only
while that StubPath names no existing file. A refused read
(IFEO `DefenderAgentScan.exe`, WinError 5) is a listed problem, not a clean
result. Real machine raw -> kept (after the final-review rule, 2026-10-15):
SilentProcessExit 0 -> 0, Active Setup 11 -> 4 (Brave, Chrome, Google
Platform Experience, Edge -- all in Program Files), Print Monitor 6 -> 0,
Netsh Helper 40 -> 8. The eight are Windows' own `dhcpcmonitor`,
`nshdnsclient`, `nshhttp` and `whhelper` (System32 + SysWOW64): embedded-signed
"Microsoft Windows" AND in the catalog, but `trust.check` stops at the
embedded signature and reports SIGNED, so the SIGNED_CATALOG rule keeps them. A real
`CommandLine`/`ActiveScript` consumer was never read (creating one needs
elevation); only the SCM pair was exercised live.

**System Management / Health**: never enable/disable a task by re-registering it
(`RegisterTaskDefinition` rewrites the principal and breaks SYSTEM/password tasks);
set `IRegisteredTask.Enabled`. Hidden tasks need `GetTasks(1)`. "Never run" is
1999-11-30. `sc qc`/`sc qfailure` use `:` not `=` (the old parser raised on every
service). Unquoted-service-path checks look at the program part only.
`TaskScheduler/Operational` is disabled by default. `all_findings()` is the fast
set the unattended run pins; `full_findings()` adds the slower live checks.

**Hardware / Disk / Restore / Software**: restore-point `CreationTime` is UTC even
though its offset reads `-000` (`restore_analysis.dmtf_to_local`;
`core.system_restore.parse_restore_point_time` is only safe for ordering).
Get-PhysicalDisk/StorageReliabilityCounter answer unelevated; `None` = not
reported, never 0; `Win32_DiskDrive` omits Storage Spaces members. `DisableDeleteNotify
= 0` means TRIM is ENABLED. Registry keeps ghost monitor EDIDs (8 keys for 3
panels): `WmiMonitorID` says connected vs remembered. The software EOL table is a
dated snapshot (`EOL_TABLE_AS_OF`), worded "past end of support", never "vulnerable".
`fetch_software()` keeps its old de-duplicated shape (the Dashboard depends on it);
the pane uses `fetch_software_inventory()`.

**Diagnose**: Event Viewer reads through `wevtutil /f:RenderedXml`, not
`ReadEventLog` (which returns only raw inserts). `LogTableWidget` listens to the casebook
and re-reads it after any change (`_resync_casebook`): a bookmark, note or tag
removed in the Casebook dialog used to stay on the row until a reload. Piped wevtutil output is the ANSI
code page, not UTF-8. Problems (critical/error/warning) are queried separately from
informational events or chatter fills the cap. The Security log is read only when
elevated and only for 4625/4740/1102/4719. `LogTableWidget` keeps the entry ON the
row (`UserRole`); never index `_entries[row]` after a sort. Kernel dump header
layout (checked on 30 real dumps): bugcheck at 0x38, params at 0x40, exception
record at 0xF00; anything under `LiveKernelReports` is a live dump, not a crash.
Reliability level is classified by (source, id): "error" in the text also matches
MSI success ("...success or error status: 0"). Windows rolls `CBS.log` into
`CbsPersist_*.cab`.

**Merge note**: these were built in isolated worktrees from an older base. Where a
rewrite dropped an earlier fix, it was restored (ErrorBanner in Restore,
`format_install_date`/`format_estimated_size`, `format_password_age`) and the old
regression tests were updated to the new interfaces rather than deleted.

### App Buster (`src/modules/app_buster/`)

The first tab of Debloat (2026-10-10): an O&O AppBuster-equivalent list of
EVERY app on the PC -- Windows apps, desktop apps, hidden and installable
ones, system and framework packages (shown, never removable), orphaned
leftovers and defect entries. It has Smart View chips, Cards or Details,
curated keep/optional/remove recommendations and removal by scope (Current
user / All users / Entire PC incl. files). It also covers install for your
account, winget updates, Modify, Properties, change tracking ("Newly
discovered") and a restore point offered before the first change. The vocabulary
(types, statuses, dialog wording) is the product manual's own. Qt-free
`engine/` (model, windows_apps, desktop_apps, orphans, recommend, views,
extras, scan, actions); only `app_buster_module.py`, `app_list.py` and
`dialogs.py` import Qt. `tools/app_buster_render.py` renders it read-only
against the real machine.

- **Installable apps come from the REGISTRY, not PowerShell.** Unelevated,
  `Get-AppxPackage -AllUsers` and `Get-AppxProvisionedPackage` are refused,
  but `HKLM\...\Appx\AppxAllUserStore` (`Applications` = provisioned,
  `Staged`, one `S-1-5-21-...` key per user) is readable. It lists BUNDLE
  full names where Get-AppxPackage lists the main package, so compare by
  PACKAGE FAMILY -- by full name 46 installed apps looked installable.
  Install is `Add-AppxPackage -RegisterByFamilyName -MainPackage`.
- **A family is not an identity for frameworks**: 15 x86/x64 pairs share
  one family here. Framework keys carry the architecture.
- **Not every folder under `%LocalAppData%\Packages` is a package**: all 9
  without a package here were Chrome's sandbox profiles (`cr.sb.*`) and
  IE's AppContainer. Only `Name_<13 base32>` names can be orphans.
- **A WiX/Burn bundle (`BundleUpgradeCode`) whose Package Cache copy is
  gone is DEFECT, never "its files are gone"**: a bundle has no install
  folder; its MSIs keep their own entries (16 here, from the earlier
  Package Cache purge). Orphaned = uninstaller AND files gone, or an MSI
  registration with no Uninstall entry, no cached installer and no folder.
  An MSI with no Uninstall entry but a cached installer is a suite's hidden
  component (Bitdefender's three) and is left alone.
- **Every result is read back** (`actions.Outcome`): the family list after
  a removal, `-AllUsers` for the all-users scopes, `winget list` after an
  update. An unreadable list is SKIPPED "unconfirmed", never removed.
  0x80073D02 is LOCKED with the processes under the install folder; the
  person chooses close-and-retry / at next restart (HKCU RunOnce for a
  package, MoveFileEx for folders) / skip after the batch, never mid-batch.
- **Deletion guards**: `key_allowed` permits only a single Uninstall entry
  or an Installer Products/Features/UserData product key, and each is
  `reg export`ed to `%APPDATA%\WindowsTweaker\app_buster\registry-backups`
  first (no backup, no delete). `folder_allowed` refuses drive roots, the
  Windows dir, Program Files / ProgramData / profile roots themselves and
  whole profiles.
- **A cancelled Worker emits `cancelled`, not `result`**, so the batch's
  outcomes live in a list OUTSIDE the worker and the cancel handler reports
  the apps already done.
- **System apps and Frameworks are hidden outside their own chips** (2026-10-15).
  Nobody can remove them, and 80 of 278 rows here (47 + 33) buried the list
  of things that can go. `ViewOptions.show_system` (View > "Show parts of
  Windows that cannot be removed", off by default) brings them back; the
  System/Framework chips always list them (`passes_options(r, opts, view)`),
  and the notice says by kind what is hidden (`views.hidden_notice`).
- **Every row has an "About": what it is, what it does, what removing it costs**
  -- or, for a System app/Framework, why it cannot be removed
  (`engine/app_info.py` over the hand-written `engine/app_info_data.py`:
  exact package names, package-name prefixes, desktop name regexes). Shown in
  the detail panel beside the list, in Properties, in the tooltip, and
  searchable. A row the catalog does not know gets text built ONLY from what
  the scan read, and the panel says so -- never a guessed purpose. Curated
  `name`s replace unreadable ones only (GUID-named SystemApps such as
  `1527c705-...` = File Picker), and System apps sharing one display name get
  their package tail appended ("Windows Feature Experience Pack
  (Client.CBS)"). On this machine all 277 non-orphan rows are curated; extend
  `app_info_data.py` when a new app shows "not in App Buster's catalog".
- Recommendations match package name AND publisher id (`recommend.CURATED`);
  everything unlisted is **keep**. Storage `None` is "not measured" (shown
  "…" while pending, "—" once there was nothing to measure), never 0.

### Debloat (`src/modules/debloat/`)

126 catalogued apps plus 219 tweaks across two tabs, and four builtin
presets (`tweaks/definitions/builtins/debloat_*.json`) that name and
curate exactly what "Light/Full/Privacy/Custom" mean.

- **Two lists of "what apps exist" must be checked against each other,
  or entries silently vanish.** `debloat_scanner.KNOWN_PACKAGES` (what
  can be detected as installed) and `debloat.json` (the catalog with
  names/categories/removal steps) drifted — 12 real packages including
  Recall and Copilot were catalogued but undetectable.
  `tests/test_debloat_definitions.py` checks this now; keep it green
  after every catalog edit.
- **A preset file with a real name is not the same as a preset that
  runs.** Four fully-curated JSON files sat unreferenced by any Python
  for long enough that the UI's own Light/Full/Privacy/Custom buttons
  reimplemented a cruder version from scratch. If a preset needs
  changing, edit the JSON — `debloat_presets.py` is the only thing that
  should read it.
- **`TweakEngine.detect_status()` is the three-value back-compatible
  shim; `detect()` is the real five-value answer with a `reason`.**
  Debloat's tables used the shim and folded two of the five values into
  "Unknown" — exactly what the engine's own docstring says its design
  exists to prevent.
- **One restore point per apply-click, across three tabs used in one
  sitting, risks the second and third being silent no-ops** against
  Windows' own checkpoint frequency floor. `debloat_session.py` gives
  one Debloat session one restore point, reused across Apps/Tweaks/AI
  within a window, rather than creating a fresh one per click.

### Group Policy Module (`src/modules/gpresult/`)

One sidebar pane (`ModuleGroup.MANAGE`, `requires_admin = False`) over ten
modules. It is a *report*, not an editor — `gpedit.msc` and `rsop.msc` are
buttons on its toolbar. The tree has three roots: **Computer Configuration**,
**User Configuration**, and **Policy Audit** for findings that are this tool
comparing two sources rather than anything Windows said.

| File | Qt? | What it owns |
|---|---|---|
| `rsop_runner.py` | no | runs `gpresult /x`, per scope; also `export_html_report`, `mmc_console_path` |
| `rsop_parser.py` | no | RSOP XML → `RsopResult` / `RsopScope` / `GpoInfo` / `PolicySetting` / `ExtensionStatus` |
| `pol_parser.py` | no | decodes `Registry.pol` (PReg) → `PolFile` / `PolicyValue`; `local_policy_files()` |
| `policy_drift.py` | no | `.pol` vs the live registry → `applied` / `different` / `missing` / `unreadable` |
| `tattooed.py` | no | values in the four policy branches that no `.pol` accounts for |
| `tweak_conflicts.py` | no | this app's own tweaks that write into policy-managed keys |
| `admx_catalog.py` | no | offline (key, value) → friendly name / explain text / gpedit path index over `C:\Windows\PolicyDefinitions` |
| `rsop_snapshot.py` | no | `save_snapshot` / `list_snapshots` / `load_snapshot` / `diff_rsop` |
| `gpupdate.py` | no | runs `gpupdate` streaming, `parse_output` decides the verdict |
| `gpresult_module.py`, `snapshot_dialog.py`, `gpupdate_dialog.py` | yes | the pane and its two dialogs |

**Only the three UI files import Qt** — the same split `scan/`+`store/` keep in
TreeSize, and it is why every rule above is tested headless.

The recurring theme, and the reason most of these files exist:

- **`gpresult /x` unelevated exits 0 and returns half the report.** The XML is
  well-formed and contains only `<UserResults>`; the computer half is refused
  with no error anywhere. Asking for it explicitly (`/scope computer`) is what
  makes the refusal visible — it exits 1 saying "Access Denied". So a missing
  `<ComputerResults>` is reported as **not collected, with the reason**, never
  as "no computer policy". `RsopScope.available` carries that, set from
  whether the element was *present*, not from whether its lists were empty.
- **`gpupdate` does the same thing**: it prints "Computer policy could not be
  updated successfully" in the middle of otherwise normal output and still
  exits 0. The verdict comes from `parse_output` (`STATUS_SUCCESS` /
  `STATUS_PARTIAL` / `STATUS_FAILURE` / `STATUS_CANCELLED`), and `returncode`
  is one signal among several. `/logoff` and `/boot` are **never** passed —
  they perform the logoff or reboot rather than suppressing the prompt; stdin
  is `DEVNULL` so the prompt reads EOF, and the requirement is detected from
  the output wording instead.
- **`Registry.pol` is world-readable even when `gpresult` refuses.** On a
  machine that is not domain-joined, local policy is the only policy there is,
  so `pol_parser` fills in unelevated what the RSOP call dropped — with no UAC
  prompt at all.
- **A refused read is never reported as an absent value.** `policy_drift`
  keeps `missing` and `unreadable` apart, the same distinction `rsop_parser`
  draws between an empty scope and a refused one and `tweak_engine` draws
  between `ERROR_FILE_NOT_FOUND` and `ERROR_ACCESS_DENIED`. Collapsing them
  invents drift and sends someone hunting for it.
- **A scope becoming visible is not the machine changing.** Snapshot the
  report unelevated, then elevated, and a naive diff announces hundreds of new
  settings. `rsop_snapshot` reports that as a *visibility* change
  (`VISIBILITY_GAINED`/`_LOST`) and does not walk the scope's contents.

Smaller traps, each of which cost real debugging:

- **`Registry.pol`'s type and size fields are exactly four bytes, never scanned
  for the `;` delimiter.** A 59-byte record encodes its size as `3B 00 00 00`,
  and `0x003B` *is* the UTF-16 code unit for `;` — a delimiter scan terminates
  the field early and desynchronises everything after it. It parses this
  machine's six records perfectly and corrupts the first real domain policy it
  meets.
- **A key-only `.pol` record is not drift.** This machine carries
  `Software\Policies\Microsoft\Windows\Safer` as REG_NONE with an empty value
  name and zero bytes — it exists to create the key. There is nothing to
  `QueryValueEx`; key existence is the whole question.
- **Most ADMX values are not on the `<policy>` element.** On this machine
  1,365 of the 3,502 policies have no `valueName` attribute — their values come
  from `<elements>` children (2,297 carry one) and from `<item key= valueName=>`
  rows (4,379 of those). Indexing
  only the policy attribute misses most settings anyone actually sets. `<list>`
  has no value name at all, so it lands in a separate key-only index consulted
  only after an exact miss.
- **Tattooed findings are grouped by branch, not listed flat.** Windows' own
  shipped UAC defaults under `CurrentVersion\Policies\System` are technically
  tattooed too, and a flat list reads as far more alarming than it is.
- **The tweak-conflict wording is "can be reverted without warning", not "is
  reverted every 90 minutes".** With default settings the Registry CSE skips
  processing when no GPO version changed, so a hand-written policy value can
  sit untouched for weeks. A tweak writing the *same* data as policy is
  duplicating it (harmless); one writing *different* data is fighting it and
  will lose — reported separately, never collapsed.
- **`rsop_snapshot` listing must not deserialise the payloads.** An elevated
  report is megabytes of JSON. Each snapshot writes a small `.meta.json`
  sidecar and listing reads only those; a snapshot missing its sidecar still
  lists, by falling back to its payload for that one file.
- Nothing in `tweak_conflicts` loads at import time — ~800 tweak definitions is
  not a cost to pay for `import`.

`rsop_snapshot`, `snapshot_dialog`, `gpupdate` and `gpupdate_dialog` are
imported inside the pane's button handlers, so they are listed in
`HIDDEN_IMPORTS` (`pyinstaller_common.py`) — miss one and the frozen build runs
fine until someone clicks Snapshot, Compare or Refresh Policy.

### Scripts / File Forensics (`src/modules/scripts_hub/`, `src/modules/file_forensics/`)

`ScriptsModule` is a `CompositeModule` (`ModuleGroup.TOOLS`, `requires_admin
= False`) meant as a home for hand-rolled utility tools — File Forensics is
the first child, and a second tool later is just another entry in
`self.children`. File Forensics itself is a redesigned, professionalized
rebuild of a one-off PowerShell script (`Find-FileCreator.ps1`): search a
folder, and for every file see who has it open right now and a ranked guess
at which process created it, plus live folder watching, SHA256/VirusTotal
lookup, and persistent run history.

Built entirely on this app's own existing process-forensics engine
(`core/procengine/`, built for Process Explorer) rather than reimplementing
any of it:

| Need | Reused from |
|---|---|
| "What has this file open" | `core.procengine.findref.find()` — the same native NT handle enumeration Process Explorer's own Ctrl+F uses |
| Process start times, for the creator heuristic | `core.procengine.ntquery.system_processes()` |
| A creator candidate's exe path / user / elevation | `core.procengine.details.resolve(pid)` — never raises, reports refusals per-field |
| "Is the likely creator signed" | `core.procengine.signatures.verify_signature(path)` |
| SHA256 + VirusTotal lookup | `core.virustotal_client` — the same client `process_explorer_module.py` uses, key from `core.api_keys` (Windows Credential Manager; a legacy `virustotal.api_key` in config.json is migrated) |
| Kill the locking process | `core.procengine.actions.end_process(pid)` |
| Persistent run history | Same shape as `quick_fix_history.py`: a capped JSON array under the app data dir |

**No PyQt6 below the UI layer** — everything under `file_forensics/engine/`
(`file_metadata.py`, `device_paths.py`, `locking_processes.py`,
`creator_heuristic.py`, `reputation.py`, `analysis.py`, `folder_watcher.py`)
is Qt-free, the same `scan/`+`store/` split TreeSize and Monitor Control
keep, for the same reason: it lets the engine test headless.

- **`findref.find()` matches NT device paths, not drive letters.** A search
  target like `C:\Users\...\Temp` has to go through `device_paths.py`'s
  `QueryDosDeviceW`-based translation to `\Device\HarddiskVolumeN\...` once,
  up front — passing the drive-letter form straight into `find()`'s
  substring match silently finds nothing.
- **`FolderWatcher.stop()` must be called explicitly — `worker.cancel()`
  alone does not interrupt it.** The watcher blocks in
  `WaitForMultipleObjects([overlapped.hEvent, stop_event], False, INFINITE)`
  on real `ReadDirectoryChangesW` overlapped I/O; `worker.cancel()` only
  sets a Python-level flag the blocking kernel wait never looks at. `.stop()`
  signals the real Win32 event the wait is actually listening on. Both
  `on_deactivate` and `on_stop` route through the module's own
  `_stop_watch()`, which calls both.
- **One stuck handle must not hide the rest of a process** (`core/procengine/handles.py`,
  2026-10-20). A file opened for synchronous I/O blocks `NtQueryObject` while another thread
  waits in a synchronous call on it (`ReadDirectoryChangesW` on a directory, a device read);
  the old single-thread pass then lost every name after it, so a full test run's search for
  this process's own open file said `0 matches`. `HandleNamer` now abandons a query that
  stalls `STALL_SECONDS` (0.2 s), marks that ONE handle, continues on a fresh thread, and
  remembers the object (`_BLOCKING_OBJECTS`) so the next search skips it; a late answer
  removes it again. `tests/test_procengine_findref.py`'s `stuck_directory_handles`
  reproduces it.
- **A refusal is never collapsed into "nothing found."** Per-file analysis
  refusals, `os.walk` directory refusals, a corrupted history file, and a
  discarded `kill process` result are all surfaced rather than silently
  dropped — the same rule Security Dashboard and the Tweak System hold
  elsewhere in this app.

**Script Library v3** (2026-10-16): 621 scripts -- 342 client, 279 server/Wintel
(`catalog/client_more.py`, `server_ad.py`, `server_infra.py`, `server_ops.py` added
to the files below; new server categories Group Policy (domain), Storage & free
space, RDS, WSUS, Certificate Services, Print server, Log parsing and Fleet).
Full check, elevated and standard user: 0 failures; elevated 402 ran + 217 NOT
AVAILABLE here. Facts the runs added:
- **`Win32_Volume` and `Win32_ShadowCopy` return NOTHING for a standard user**,
  and `Get-Process -IncludeUserName` throws -- a free-space check over
  Win32_Volume would have said "every volume is fine" unelevated. Guarded.
- A provider that is not registered (`Wininit`, `Winlogon` here) makes
  `Get-WinEvent -FilterHashtable` throw; `catalog._base.EV`'s `EvRead` treats
  that like "no events", and tells apart a log that does not exist (NOT
  AVAILABLE), no match ([OK]) and a refusal (ERROR).
- **Fleet scripts** read `%APPDATA%\WindowsTweaker\scripts\servers.txt` (one
  name per line) and fall back to THIS computer, so they were really run
  here; they use CIM over DCOM (`New-CimSessionOption -Protocol Dcom`, no
  WinRM), never `Win32_Product` (it triggers MSI self-repair) but
  `Win32_InstalledWin32Program`, and StdRegProv for pending-reboot keys.
- **The scripts are inside the exe**: catalog modules are compiled into the
  PYZ (listed in `HIDDEN_IMPORTS`); a built-in is written to the running PC's
  %TEMP% only when run. `tools/check_frozen_scripts.py` reads the built exe's
  PYZ and exits 1 if any `scripts_hub` module is missing -- run it after a build.
- **Server modules are NOT bundled -- they cannot be.** ActiveDirectory,
  DnsServer, GroupPolicy, Hyper-V, FailoverClusters, WSUS... are Microsoft
  components installed by Windows. `scripts_hub/modules_catalog.py` maps each
  script to its requirement from the guard cmdlet it checks first (`ad` 70
  scripts, `dns` 19, `hyperv` 19, `gpo` 17, `dhcp` 17, `iis` 17, ...),
  detects them in one PowerShell call (`Get-Command <probe>`; a key missing
  from the answer is "unknown", never "not installed"), and installs the
  supported way: RSAT Features on Demand on 10/11 (`Add-WindowsCapability
  -Online -Name Rsat.<x>.Tools~~~~0.0.1.0` -- all 21 names read from
  `Get-WindowsCapability -Online -Name Rsat*` here), optional features for the
  Hyper-V/IIS modules, `Install-WindowsFeature` on Server (documented names,
  not run here). Dedup, MPIO, Windows Server Backup and a CA are roles with no
  client tool and say so. The install runs in a visible elevated PowerShell
  window (`ShellExecuteW runas`, `-NoExit`) -- verified end to end with a
  read-only command through the same path. WSUS-managed PCs fail
  Add-WindowsCapability with 0x800F0954 unless policy allows Windows Update;
  the confirm dialog says so. UI: "Required modules…" lists all of them, and a
  script's card shows its requirement and "Install required module…".
- **The scripts folder is a setting** (`modules.scripts.folder`, "Change…" /
  "Reset to default" above the tree; default `%APPDATA%\WindowsTweaker\scripts`).
  `library.set_user_scripts_dir()` holds it; every run gets it as
  `%WCT_SCRIPTS_DIR%`, which is where the fleet checks read `servers.txt`
  (a test runs one against a chosen folder for real).
- **The output pane is a PowerShell console** (QSS role `iseConsole`), blue
  `#012456` PowerShell by default (white PowerShell ISE in the light theme until a scheme is saved); "Console colors..." picks a scheme
  (`semantic_colors.CONSOLE_PRESETS`: PowerShell, PowerShell ISE, Campbell,
  Dark), per-role overrides, font and size (`console_style.py`, config
  `modules.scripts.console`; only changed roles are saved). Colours go on the
  WIDGET (`console_style.widget_qss`): `palette(base)` in the app QSS was
  tried and Qt resolved it against the application palette, so the pane stayed
  grey. Font/size go through `[consoleFont]`/`[consoleSize]` property rules
  generated by `qss_rules()`, present in both sheets (a test checks). A
  `PS <dir>> .\<id>.ps1` prompt before the run and a fresh prompt after;
  built-ins start in the user's profile like ISE. Two real defects this
  fixed: `setFont(Consolas)` was overridden by the application stylesheet, so
  tables and Format-List colons did not line up (fonts must come from QSS),
  and the `Key : value` regex coloured IPv6 table rows (`UDP   ::`) as keys --
  the colon must now be followed by a space or the end.
- **Editing**: "Edit" (menu: PowerShell ISE / VS Code / Notepad, ISE first
  when installed) opens a user script in place; a built-in is first copied by
  `library.export_for_editing` to the scripts folder as `<id>.ps1` with a
  `.SYNOPSIS` header and the body unwrapped (`editable_source`), never
  overwriting an existing copy. "New script…" starts from a template. User
  scripts run their file with `-File`, so edits apply on the next Run.

**Script Library catalog** (2026-10-16): 285 READ-ONLY scripts -- the 17 core
checks below plus `scripts_hub/catalog/` (one module per area, `_base.maker`
wraps bodies), in a three-level tree: Windows client (18 categories, 222
scripts) / Windows Server (AD, DNS, DHCP, IIS, Hyper-V, File server, Failover
Cluster, Roles & features -- 63) / My scripts. `tools/script_library_check.py`
parses EVERY body with PowerShell's own parser, then runs each one and fails
on non-zero exit, an `ERROR:` line, CLIXML, empty output or a timeout; run it
elevated AND with `runas /trustlevel:0x20000` (both: 0 failures; 225 run, 60
server scripts print NOT AVAILABLE here -- they were only parsed, and their
card says what they need via `Script.requires`). What the runs found:
- **More silently-empty reads**: `Get-Partition` returns NOTHING for a
  standard user (now `need_admin`), like `Get-DnsClientCache`; Get-Printer &
  co. return nothing when the spooler is stopped (Disabled here), so every
  print check states the spooler first; `Get-WindowsOptionalFeature` THROWS
  unelevated whatever `-ErrorAction` says (call it only elevated); PowerShell
  2.0 is gone from Windows 11 24H2+, so "feature absent" elevated is the
  answer, not a refusal; `query user` exits 1 on success (`quser` exits 0);
  `wsl --list` exits 1 with no distribution and writes UTF-16 (`WSL_UTF8=1`).
- **The antivirus (Bitdefender) refuses some launches.** A PowerShell COMMAND
  LINE that decodes Base64, or an `-EncodedCommand` body that walks browser
  profile folders, failed CreateProcess with "Access is denied". Built-ins
  therefore run from a temp `.ps1` (`-File`, UTF-8 BOM, deleted after), a
  refused launch is an `ERROR:` line rather than an exception, and there is
  deliberately no browser-extension inventory (as a file it was held open).
- **Colour**: `output_style.spans(line)` (Qt-free) classifies `[OK]`/`[WARN]`/
  `[BAD]`/`[INFO]`, `ERROR:`, `NOTE:`, `NOT AVAILABLE`, `==` headings, `----`
  rules (the line above a rule is restyled as a table header) and `Key : value`
  lists; the pane maps kinds to `semantic()`/`chrome()` colours. Audit scripts
  use the `CHK` helper so every verdict line carries the value it read.
- `test_script_library.py` fails if any built-in calls a state-changing cmdlet
  (`Verb-Noun`, so `--disable-interactivity` is not `Disable-...`; `New-Object`
  and `Set-StrictMode` allowed) or command (`reg add`, `sc config`...).

**Script Library** (2026-10-16, the hub's FIRST tab: `scripts_hub/library.py`
+ `support_bundle.py`, Qt-free; `library_module.py` is the pane). 17 built-in
READ-ONLY checks in four categories (who restarted the PC and why, uptime +
Fast Startup, automatic services not running, software installed in 14 days,
hotfixes, listening ports with their program, ipconfig, DNS cache, routes,
saved Wi-Fi names, local Administrators by SID S-1-5-32-544, non-Microsoft
scheduled tasks, certificates expiring in 60 days, firewall profiles, shares,
system summary, third-party drivers), plus the user's own `.ps1/.cmd/.bat` from
`%APPDATA%\WindowsTweaker\scripts` (first comment block = description; the run
confirm shows the WHOLE file; they can change anything). Output streams through
`Worker.signals.log_line`; Stop and the timeout kill the process TREE.
`tests/test_script_library.py` fails if a built-in contains a writing verb.
Every built-in was run elevated AND with a `runas /trustlevel:0x20000` token
before it shipped; what that found:
- **`Get-DnsClientCache` returns an EMPTY list, no error, for a standard user**
  (0 entries vs 94 elevated; `ipconfig /displaydns` says "requires
  elevation"). The check refuses unelevated rather than say "cache is empty".
- `Get-Process -IncludeUserName` THROWS unelevated (not suppressed by
  `-ErrorAction`). Redirected PowerShell serialises errors and progress to
  stderr as CLIXML (`#< CLIXML`, `<Objs ...>`), so built-ins run with
  `-OutputFormat Text`, `$ProgressPreference = 'SilentlyContinue'`, and the
  body wrapped in `& { } 2>&1` that prints each ErrorRecord as one
  `ERROR:` line. Bodies go in as `-EncodedCommand` (quotes and newlines
  survive). An `admin=True` check prints a `NOTE:` line unelevated saying what
  is missing (non-Microsoft tasks: 66 lines unelevated vs 110 elevated).
- **Support bundle** ("Collect support bundle…"): one zip on the REAL Desktop
  (`known_folder`, OneDrive-redirected here) with systeminfo, ipconfig, route,
  netstat, driverquery, services, installed programs, 7 days of
  System/Application (+Security elevated) `.evtx`, gpresult HTML, powercfg,
  dxdiag and the library checks. `MANIFEST.txt` lists every step as OK /
  FAILED (exit + last words) / SKIPPED (why) / TIMED OUT / CANCELLED -- never
  a silently missing file. Measured: 31 OK in 19 s elevated; unelevated 27 OK
  + 2 SKIPPED (Security log, `powercfg /requests`), and the manifest notes
  that unelevated `gpresult` holds only the user half.

### Game Mode (`src/modules/game_mode/`)

Sidebar entry (`ModuleGroup.OPTIMIZE`, 2026-10-16): gaming
recommendations for THIS PC plus a reversible Game Mode ON / OFF. Qt-free
`engine/` (`catalog`, `system`, `shell_launch`, `journal`, `session`,
`advice`); only `game_mode_module.py` imports Qt. `tests/test_game_mode.py`
drives ON/OFF against a stateful fake; `tools/game_mode_roundtrip.py` is the
REAL round trip (elevated; snapshots plan, services, Game Bar values and
priorities, closes only two probes it starts itself -- Paint and a copy of
Character Map with arguments -- and exits 1 on any difference). Passed here
twice: ON ~4 s, OFF ~3-7 s, state identical, probes back unelevated.

- **ON journals each change BEFORE making it** (`journal.py`,
  `%APPDATA%\WindowsTweaker\game_mode\session.json`, `done` False then True);
  OFF reads only that file, so it works after a crash, a closed app or a
  reboot, and deletes it only after complete recovery (`last_restore.json`
  keeps the report).
  The lazy **History** tab reads `game_mode/session_history.json`: an atomic,
  capped list of the latest 100 sessions, with preset, duration, ON action
  breakdown, measured handle/process reduction and restore issues. Its
  Qt-free `engine/session_history.py` records ON immediately, updates the
  same entry on partial OFF/retry, and completes it from `Journal.finish()`.
  History failures are reported without blocking recovery.
  OFF restores the recorded BEFORE state only: a service already running is
  not started twice, an app already open is not reopened, a priority someone
  changed since is left alone, an absent registry value is deleted again.
- **Services are only STOPPED, never reconfigured** (start type untouched,
  so a reboot alone brings them back). Unelevated they are skipped and said
  so. While ON and the app is open, `enforce()` re-stops every minute the
  ones Windows restarts by itself (`restop`: Search, Update, Orchestrator,
  BITS, Delivery Optimization) and the PC is kept awake
  (`SetThreadExecutionState`). Security software is on no list and in
  `NEVER_CLOSE`, with game launchers and the shell.
- **The power plan follows the CPU.** A dual-CCD X3D (Ryzen 9 x900X3D /
  x950X3D, this PC's 9950X3D) with AMD's `amd3dvcacheSvc` gets BALANCED --
  AMD's guidance: it is the plan under which Windows parks the CCD without
  the cache while a game runs; High/Ultimate keep both awake. Everything
  else gets Ultimate/High performance. This PC sat on Ultimate.
- **Closed apps are reopened UNELEVATED through the shell**
  (`shell_launch.py`: ShellWindows -> desktop folder view -> IShellDispatch2
  .ShellExecute, measured Medium integrity). That ShellExecute runs inside
  explorer and BLOCKS while explorer shows a modal "not found" box -- found
  by asking for Calculator, which is not installed here (it left two dialogs
  on screen) -- so every launch has its own thread and a 15 s timeout, and
  packaged apps go as `explorer.exe shell:AppsFolder\<AUMID>` (returns in
  0.09 s). The AUMID comes from `GetApplicationUserModelId`; an app that ran
  elevated is not reopened (and says why). OneDrive uses `/shutdown` only
  under the resolved ProgramFiles/LocalAppData OneDrive folders, launched
  unelevated through the shell; others get WM_CLOSE, then are ended after 8 s.
- **Two presets, Recommended and Maximum** (`session.preset`; every catalog
  entry has a level REC / MAX / OPT). Maximum closes catalogued programs;
  unknown programs are unticked until chosen by the user. Protected patterns --
  launchers, the shell, antivirus, Outlook/Office for their .pst/.ost,
  peripheral tools such as G Hub/Razer/SteelSeries, monitoring/fan tools,
  terminals and AI agents, this app -- are never closed. Browsers reopen with
  `--restore-last-session`; Maximum also stops more Windows services (AI
  Fabric, diagnostics, sync/contacts per-user instances by pattern
  `OneSyncSvc_*`) and turns transparency and window animations off. Both
  pause Windows Automatic Maintenance
  (HKLM `...\Schedule\Maintenance\MaintenanceDisabled` = 1; absent before
  here, deleted again by OFF) and 21 updater/maintenance scheduled tasks
  (`catalog.TASKS`, via `IRegisteredTask.Enabled`, never re-registered; a
  protected task is reported and not journaled).
- **A game already running is never closed, whatever is ticked**
  (`running_apps`): anything whose ancestors include a game launcher
  (`catalog.LAUNCHERS`; a parent counts only while it is OLDER than its
  child, PIDs are reused), anything running from a game folder
  (`GAME_FOLDERS`: steamapps, Epic Games, XboxGames, Riot Games, \Games\
  ...), and the owner of a full-screen foreground window
  (`fullscreen_pids`). A helper whose parent is another listed program is
  folded into it (`_fold_helpers`): VS Code's `pet.exe`/`copilot-runtime.exe`
  are VS Code, Codex's computer-use helper is Codex. The first real preview
  of Maximum would otherwise have closed `DefenderSessionHelper.exe`
  (Defender), `GameInputRedistService.exe` (game controller input) and Git's
  `bash.exe` -- all now in `NEVER_CLOSE`. Discord is MAX (closed and
  reopened); ~80 apps are catalogued (sync, torrents, chat, browsers,
  updaters, wallpaper engines, work apps).
- **The user's first real Maximum ON (2026-10-16): 218,241 -> 119,147 handles,
  327 -> 190 processes**, WoW (started by Battle.net) left running. What it
  taught: SearchHost came back ONE SECOND after it was closed (now OPT --
  closing it only costs CPU); AppControl came back one second later too,
  restarted by its own `appcservice` (now stopped first, MAX); Windows
  restarted Search, Update and PcaSvc within minutes, so `enforce()` now
  re-stops EVERY service Game Mode stopped, at most `MAX_RESTOPS` (3) times
  each, then leaves it running and says so once. Round 3 added InventorySvc
  (REC), Display Enhancement, Cloud Backup, Now Playing, Radio Management,
  Data Usage, AutoPlay detection, Health Experiences, Devices Flow (MAX),
  WLAN AutoConfig only when `wifi_connected()` is False (NdisPhysicalMedium 9,
  language-independent; this PC is on 2.5 GbE), and an optional Explorer restart as
  the LAST step when explicitly ticked (`restart_explorer`: Explorer here held 11,273
  handles; AutoRestartShell=1 brings it back, a one-shot LIMITED scheduled
  task starts it as the user if not). CyberGhost (UI + 7 WebView2, ~6,700
  handles) stays OPT because of the VPN.
- **4,000 handles is not reachable, and the pane says so with numbers**
  (measured 2026-10-16: 227,720 total; kernel System ~8,400, session-0
  Windows services ~46,000, Bitdefender ~13,000; `msedgewebview2` x40 =
  28,212 belonging to host apps). Maximum's estimate here: ~95,600 freed,
  ~130,000 left. `session.freed_estimate` walks each WebView2/conhost up to
  its host, because those helpers go when the host goes.
- **A service stopped before and running after was not necessarily touched.**
  The elevated round trip saw `wuauserv` and `WdiSystemHost` go from stopped
  to running: Update Orchestrator and the Diagnostic Policy Service start
  them when THEY are started again. OFF never stops a service it did not
  stop; the tool reports such services as "started by Windows on its own".
  Transparency and animations were already off on this PC, so Maximum had
  nothing to change there and said so.
- **Packaged apps are reopened only after `package_installed()`** (the
  family folder under `%LOCALAPPDATA%\Packages`), then as the
  `shell:AppsFolder\<AUMID>` item through the desktop shell (0.06 s) -- the
  earlier `explorer.exe <item>` form left an extra explorer process.
  Closing/reopening was round-tripped with the two probes only; the
  user's own Chrome/WhatsApp/Code were never closed by a test.
- **Advice states what it read** (`advice.collect` ~0.6 s). Found here on
  day one: the active display at 60 Hz where it offers 144 Hz, Xbox Game Bar
  (`Microsoft.XboxGamingOverlay`) NOT installed -- removed by an earlier
  debloat, and the V-Cache optimizer needs it to know a game is running --
  deluge running, three resident Snipping Tools (7,067 handles).

- **Recovery safety (2026-10-17):** OFF retains only unresolved actions for
  retry and stays ON with an explanatory banner; corrupt journals remain
  untouched. Registry, service, task, plan, priority and app restore targets
  are validated before use. ON/OFF/enforce share one operation lock, OFF
  waits for an active enforce worker, and atomic writes use unique temp files.
- **Process safety:** closing and priority changes recheck PID + creation
  time. Shared antivirus patterns protect all catalogued vendors. Explorer
  restart is opt-in in every preset and warns about interrupted copies and
  closed folder windows. ON confirmation defaults to Cancel and warns that
  programs still open after 8 seconds are ended, losing unsaved work.
- **Long sessions and advice:** state/startup show ON duration; after six
  hours the banner and each enforce run recommend OFF because updates,
  maintenance and updaters remain paused. Unreadable V-Cache state is UNKNOWN;
  HAGS describes only the Windows request, and HVCI-off wording is neutral.
- **Handle work (2026-10-19), measured live with Maximum ON/OFF:** 174,697 ->
  117,004 handles with VS Code + ChatGPT kept open (they run the agents);
  without dev tools ~95k, ~88k with CyberGhost ticked. The floor is Windows:
  kernel 5-7k, session-0 services ~40k, Bitdefender ~9k, shell ~15k, WoW +
  Battle.net ~6.5k -- a total near 7-8k is not reachable on Windows 11.
  A program an agent runs in (`catalog.WORK_IN_PROGRESS`: claude.exe,
  codex.exe) is offered but never ticked by a preset, and labelled. Idle
  launchers (`IDLE_CLOSABLE_LAUNCHERS`: Steam/Epic/EA with no game under them)
  are closed; Steam quits via `-shutdown` (`QUIT_ARGS`). TextInputHost,
  SearchHost and StartMenuExperienceHost come back within 3 s at the same
  handle count (measured), so closing them is pointless; ShellExperienceHost
  does not (until a flyout is opened) and is MAX. `_post_close` catches
  `pywintypes.error` -- it is NOT an OSError, and a window closing mid-
  enumeration aborted ON halfway. An app minimized or in the tray before ON
  comes back minimized at OFF (`window` in the journal, SW_SHOWMINNOACTIVE,
  then `keep_minimized` for 15 s -- Teams/WhatsApp ignore the launch show
  command); verified live.
- **These came from a `/gpt` review (2026-10-17, seven Codex workers)** and were
  implemented by Codex, then checked here: `_post_close` had called `alive()`
  -- a full process snapshot -- once per WINDOW and now takes one snapshot;
  `RmSvc` is OPT (it did not stop within 25 s, which made ON take 41 s) and a
  service stop now waits 12 s at most. Elevated round trip after the fixes:
  ON 9.5 s, OFF 12.2 s, state identical, PASS. The round-trip tool's
  Character Map probe is gone: a copy launched from %TEMP% is now blocked with
  a modal Explorer error on this PC, so only Paint is closed and reopened.

**Optimise OS** (Game Mode's 4th tab, 2026-10-21; `engine/optimise.py`,
`engine/space.py`, `engine/app_usage.py`, Qt only in `optimise_tab.py`).
Persistent preferences, independent of Game Mode ON/OFF; Apply and Revert are
REFUSED while Game Mode is ON (or its journal is unreadable).
- **Reversible items** share one contract: read the exact before-state
  (registry presence/type/value/key presence, SCM start type + delayed flag +
  running, feature/capability state), journal it in `optimise.json` with
  `done` False BEFORE the write, read back, mark `done`; Revert restores in
  reverse order and reads back; a refused read is never journaled and a
  corrupt journal is left untouched. Tailored = T items, Maximum = T + M, O is
  offered but never ticked. T: menu/hover delay, Explorer to This PC, folder
  tips, Remote Assistance off (`fAllowToGetHelp` 1 -> 0), RetailDemo Disabled
  (was Manual). M: SysMain, USB suspend (AC), Chrome/Brave
  `BackgroundModeEnabled=0` policy (only when the browser is installed; a
  policy key the profile created is deleted again on revert, only if empty),
  remove capabilities Handwriting/MathRecognizer/StepsRecorder. O: background
  apps, Ink Workspace policy (only with NO pen/touch -- PnP digitizer usage
  page 0x0D + SM_DIGITIZER; unreadable = not offered), Work Folders, SMB Direct
  (only when `Get-NetAdapterRdma` lists none), IE mode / legacy WMP / VBScript
  capabilities, SNMPTrap Disabled, Print Management console.
- **Capabilities**: removed with `Remove-WindowsCapability -Online` (journaled
  first, RestartNeeded reported); Revert runs `Add-WindowsCapability`, which
  needs Windows Update / internet (payloads are not kept locally; on this
  Insider build one may not exist), so a failed re-add stays in the journal
  WITH its `error`, never marked reverted. `NEVER_OFFER` (Hello.Face,
  Language.Basic/OCR/Speech/TTS, PowerShell ISE, OneSync, NetFX3, OpenSSH,
  Notepad, Wallpapers, DirectX DB, every Wifi/Ethernet driver capability,
  Sense) is refused even natively. `Get-WindowsCapability`/`-OptionalFeature`
  are read as one listing per kind (~4 s each here), cached 15 s, dropped on
  every write; a state other than the known ones (e.g. Staged) is refused.
- **Free up space** is ONE-WAY, its own confirmation, never journaled:
  temp (keeps < 24 h), WU download cache (stop_wuauserv), WER, crash dumps
  (user/minidump/MEMORY.DMP, nested items deduped), Windows logs >= 30 days --
  scanned through `scan_cache.cached_scan`, deleted ONLY through
  `delete_items_report` (which records `cleanup_history`), never through
  `run_cleanup_safe_stage` (its safe sweep takes shader caches, Prefetch, the
  Recycle Bin). Component store cleanup is `run_dism_stage`
  (StartComponentCleanup, never /ResetBase). DISM skips when `core.pending_reboot`
  needs a restart and otherwise coordinates its own lock; WU cache is refused
  only when `Microsoft.Update.Installer.IsBusy` is true or unreadable.
  TrustedInstaller/TiWorker are never stopped. Excluded and said so: shader caches, Recycle Bin,
  restore points, browser data, Prefetch and installer/driver stores. The tree
  shows present/eligible bytes from a combined cancellable walk; selection
  totals use eligible bytes and deduplicate across groups. Delivery Optimization
  is selected by default when present, measured from `FileSizeInCache`, removed
  only by `Delete-DeliveryOptimizationCache -Force` (absolute PowerShell path).
  Thumbnail cache reuses the catalog, excluding iconcache; both it and verified
  legacy TEMP logviewer_cab_ output (>= 1 h) start unticked. Windows.old belongs
  to the unelevated Windows cleanup recommendations link, never this cleanup.
  Log Viewer owns UUID extraction folders under LOCALAPPDATA/WindowsTweaker/
  logviewer-extract, leases them with PID + process creation time, releases on
  document replacement/close/stop (not navigation), and sweeps stale leases at startup.
- **Apps you may not use** are suggestions only: UserAssist (ROT13, count @4,
  FILETIME @60; `UEME_*` and implausible dates skipped), BAM for the current
  SID (device paths via QueryDosDevice), Prefetch (exe name only, so it can only
  make an app USED). Matched by full path (DisplayIcon program or anything
  under InstallLocation; AppX by family or install folder). "No usage record"
  is UNKNOWN, never unused. Measured here 2026-10-21: records only reach back to
  2026-09-04 (the reinstall), 13 used, 7 unknown, ZERO suggestions; the pane
  says so. Drivers/runtimes/frameworks/security/AMD/launchers and games
  (incl. AppX with `MicrosoftGame.config`) and the owner's protected list are
  never suggested. The only action is "Open in App Buster".
- **Read-only notes**: wisvc Disabled on an Insider build (build above
  `RELEASED_BUILD_MAX` 26200, or a WindowsSelfHost BranchName), XboxGipSvc
  Disabled. Read live, never changed.
- `tools/optimise_os_roundtrip.py` (elevated, never run by tests) round-trips
  every Maximum registry/service/power item incl. T5, T6, M3, M4; it does NOT
  touch the capability removals or the one-way cleanups, and says so.

### Game Mode upgrade (2026-10-29)

The 29-wave Game Mode upgrade lives in new Qt-free engines plus a Session tab:

- `engine/game_config.py` owns `modules.game_mode.settings`, profiles,
  `game_mode.protected_patterns`, `protected_publishers`, bindings and weekly
  schedules; `export_settings`/`import_settings` validate before replacing.
- `engine/game_library.py` scans Steam/Epic/user game paths; binding is explicit,
  never inferred. `engine/session_control.py` owns auto-OFF decisions (session
  limit + bound-game grace), pause state, weekly windows and priority values.
- `engine/health_audit.py` compares journal entries with live services/tasks/
  plan/registry and repairs only drift; `engine/history_export.py` provides
  filters, aggregates, notes, CSV/JSON and retention trimming; `metrics.py` is a
  failure-tolerant snapshot; `preflight_guard.py` names reboot/owner/battery
  conflicts.
- `session_tab.py` is the Session tab: session banner, auto-OFF, restore-point
  toggle, notifications, close grace/force, bound-game priority, AC guard,
  profiles, protection, schedules, health audit, selective undo, settings
  export/import, recovery details and Resume last.
- `session.py`: protected patterns/publishers, configurable close grace and
  force-close, bound-game priority boost (journaled with `after` so OFF restores
  only its own change), selective `undo_action`, task-owner guard, STREAM/LOW
  presets, registry `after` evidence and a small journal-write retry for
  transient Windows locks.
- `main.py --game-mode on|off [--game-profile NAME]` runs the same journaled
  session headlessly. Tray Game Mode actions and Ctrl+Alt+G publish
  `GAME_MODE_COMMAND`; the module owns the state change.
- `history_tab.py` adds filters, analytics, notes, CSV/JSON export, retry and a
  Benchmarks shortcut. Deliberate limits: benchmark hook opens Dashboard, retry
  restarts the journal path rather than per-row, and no background enforcement
  or heuristic auto-ON exists.

### Whole-app review fixes (2026-10-17)

Leads from a `/gpt` whole-app review (six Codex workers stopped at the
ChatGPT usage limit; these six leads were verified and fixed by Claude):

- **Cleanup exclusions inside a selected item**: `filter_items` drops only
  items that ARE or sit INSIDE an exclusion, so `%TEMP%` with `%TEMP%\keep`
  excluded deleted `keep`. `delete_items_report` now passes the exclusions
  into the deleter's `skip` (with `_protected_entry`); the item is cleaned,
  the excluded folder stays (listed as denied).
- **App Buster ghost registrations on a partial read**: `msi_local_packages_read`
  tells a missing key (read, empty) from a refused one; if any UserData key
  was refused, `ghost_registrations` judges nothing -- an unread
  LocalPackage is not a missing one, and an orphan row offers deletion.
- **Tweak revert of `scheduled_task` steps** had no branch at all and was
  marked reverted with the task still disabled. `_revert_scheduled_task`
  re-enables it (`schtasks /change /enable`, exit code checked), leaves one
  that was already Disabled, and FAILS on an unrecorded ("Unknown") state.
- **Firewall rules are addressed by DISPLAY name**, which is not unique; the
  delete confirmation and the double-click toggle now say how many rules
  share the name (all are affected). Since then every delete and toggle
  addresses the rule by its unique registry ID (`act_on_rule_by_id`), re-checked
  just before acting and read back after; only group toggles use the group name.
- **Hosts save** truncated the live file before writing; it now writes a temp
  file beside it, fsyncs, and `os.replace`s (verified on a scratch file).
- **`create_restore_point` reads back**: a new point (sequence above every
  earlier one) with exactly this description must exist, or it is not
  created -- Checkpoint-Computer can warn and exit 0. Measured: confirmed
  point #39 in 9.8 s.

Second batch (2026-10-17 afternoon, leads from the rerun that hit the
ChatGPT limit again; each verified in the code, then fixed):

- **Firewall reads**: `fetch_firewall_rules` RAISES when it parses no rules
  (refusal, failed call, or localised netsh field names) -- deletes and
  toggles are verified against that list, and an empty one "confirmed" them.
- **Driver installs and rollbacks are judged by read-back**:
  `_install_verdict` (version changed after install) and `_rollback_verdict`
  (the device's INF is the token again). `pnputil /add-driver old.inf
  /install` exits 0 while Windows keeps the newer, better-ranked driver, so
  an unconfirmed rollback keeps its undo token and points to Device Manager.
- **Quick Fix: leaving the pane no longer "cancels" a fix.** `action.fn`
  never reads the flag, so sfc/DISM kept running while the card said
  Cancelled and Run was enabled again. Only `on_stop` cancels.
- **Thermal**: a header is written into the marker BEFORE its first write
  (values follow once LHM has captured them), and `recover()` keeps the
  record of any header it could not hand back.
- **File Forensics**: `findref.find` matches substrings; a lock now counts
  only for the exact device path or one of its `:streams`.
- **Support bundle**: a library check that printed `ERROR:` is FAILED even
  at exit 0.
- **Sidebar**: `read_only_unelevated` modules are no longer greyed out
  unelevated (the registry already starts them).

Third batch (2026-10-17 evening, the limit was hit a third time):

- **Session-log retention matched `*.log`** in the folder the portable exe
  sits in (a shared Apps folder): any other program's log older than 30
  days, and every `.log` beyond the newest 20, was deleted at each start.
  Both rules now use `logging_service.session_log_glob(COMPUTERNAME)`.
- **Shutdown waits for workers BEFORE closing the backup database**; a tweak
  in flight lost its revert records.
- **Tweaks record each step as soon as it is applied** (`record_steps` per
  step), not after the whole tweak. `appx` steps are confirmed by a
  current-user `@(Get-AppxPackage X).Count` (the cached list is -AllUsers
  elevated, and an unreadable one used to read as removed);
  `scheduled_task` steps check `schtasks /change` exit codes.
- **Certificates**: `fetch_certs` RAISES on a refused/failed/unparseable
  read (`Get-ChildItem -ErrorAction Stop`); an empty store is still `[]`.
- **Security revert**: a read-back of `None` is APPLIED_UNVERIFIED, never
  VERIFIED (it differed from the changed value).
- **Quick Fix**: `fix_actions.begin_tracking`/`end_tracking` collect failed
  commands and service stops/starts; the card fails the run when any did.
  The WU reset waits for each service to be STOPPED, renames nothing unless
  all stopped, and RENAMES SoftwareDistribution/catroot2 to `.old-<stamp>`
  (Microsoft's documented reset) instead of deleting them.
- **Process Explorer Kill Tree** confirms, listing the descendants.
- **Processes tab**: `cancel_all` resets `_busy`/`_services_busy` (a
  cancelled Worker emits only `cancelled`).
- **Network Health**: each snapshot query that fails is named in
  `snap["unread"]` and an UNKNOWN finding; gateway/route/APIPA/DNS checks
  skip a section that was not read instead of reporting "none configured".
- Not changed, on purpose: the GPU curve write does not compare its
  read-back to the request (firmware may quantise; the pane already shows
  the curve read back afterwards).

Fourth batch (2026-10-18/19, a COMPLETE six-area review; batches A-F,
commits a26eb92..c350d3e). Facts worth keeping:

- **Windows Update never installs an AMD display driver**
  (`windows_updater.is_held_amd_display_driver`: Type 2 + Display class +
  AMD/ATI maker, or the driver title), in the tab, Run All and the
  unattended task -- and also matches `VEN_1002` in `DriverHardwareID`.
  Driver Manager holds the same devices (`provider.is_held_driver`: Display
  class + VEN_1002 or an AMD/ATI publisher) on its vendor check, its Windows
  Update check and "Check All". `updates.wu_include_drivers` defaults to False
  (code AND `config/default_config.json`); an existing config keeps its value.
  Held offers are SHOWN (2026-10-20): a greyed unselectable row "Held by
  WinClientTool", "N held" counts, held lines in Run All / unattended and the
  report, "Held (AMD display driver kept on purpose)" in Driver Manager. With
  drivers off, `fetch_pending_updates(held_out=...)` searches EVERYTHING and
  drops drivers in code (`Type` must read 1, an unreadable one is left out);
  `Type<>'Driver'` in the criteria would hide the held offers too. Measured:
  7.6 s full search vs 1.3 s without drivers. A hold check that raises refuses
  that one update instead of aborting the batch.
- **Registry tweak reverts write the ORIGINAL type** (`reg_kind` is the
  before-type), and a refused before-read stops the step -- recording None
  made the revert DELETE an existing value. Scheduled-task prior state comes
  from `schtasks /query /xml` (`<Settings><Enabled>`), never the English
  "Status:" label; unreadable = not disabled.
- **Restore keeps AppX/script steps pending** when the undo did not happen
  (failed winget/revert command, Store page only opened).
- `create_restore_point` puts `SystemRestorePointCreationFrequency` back.
- Security Dashboard: RunAsPPL **1 = UEFI-locked, 2 = not locked** (22H2+
  writes 2); "hide last user name" is `Policies\System`; firewall and ASR
  reverts restore exact per-profile / per-rule values; a refused registry
  read is `RegistryReadError` -> Unknown.
- Explorer restarts (Quick Fix) end only THIS session's explorer.exe and the
  shell comes back UNELEVATED (`WinSystem.end_explorer` / `ensure_shell`);
  an `explorer.exe` started by the elevated app would run elevated.
- PID identity: Process Explorer, File Forensics and App Buster check the
  process creation time captured before the confirmation.
- `app.log` rotates at 5 MB (`max_bytes` defaulted to -1 = never).
- F5 calls `refresh_now()` (composites, unthrottled) / `refresh_data()`.
- Thermal: the first ADLX read runs in the open job BEFORE LibreHardwareMonitor
  (LHM's GPU support loads System32's atiadlxx.dll, and ADLX from the old
  driver then binds to it and cannot see the RX 7900 XTX); `adlx._load`
  refuses when a foreign atiadlxx.dll is already loaded. "Back to factory"
  never calls ResetToFactory without a recorded baseline.
- Bitdefender blocked a Script Library body that read
  `HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy` (CMD:Heur.BZC.ZFV.Boxter);
  `os_install_media` no longer reads it.
- Codex's ELEVATED Windows sandbox broke ("helper_unknown_error: setup refresh
  had errors", even in a fresh `codex exec`); `-c windows.sandbox="unelevated"`
  worked. Batches B-F were done by Claude at the user's choice.
  ROOT CAUSE found 2026-10-20: the npm CLI 0.162.1's sandbox setup tried to change
  the ACL of the Codex desktop app's `node_repl.exe` (an MCP server in
  `~/.codex/config.toml`), got a sharing violation (os error 32) while copies of it
  were running, and treated that as fatal. 0.163.0 logs it and carries on:
  `npm i -g @openai/codex@0.163.0` fixed it, and the elevated sandbox runs commands again
  (`~/.codex/.sandbox/sandbox.<date>.log` shows `errors=[]`). If it breaks again,
  read that log first and compare `codex --version` with the desktop app's.

## Crash traces and atomic state (2026-12-06)

- **`core/crash_log.py`**: `faulthandler` writes every thread's stack to
  `%APPDATA%\WindowsTweaker\faulthandler.log`; `main.py` deletes it at a clean
  exit (`mark_clean_exit()` just before `os._exit`, which skips `atexit`). A
  file still holding a trace at the next start is moved to `crashes/` (newest
  10 kept), recorded on the timeline and shown once. Unit tests must never call
  the real `faulthandler.enable` -- pytest owns it.
- **`core/atomic_io.py`**: `atomic_write_json` / `atomic_write_text` for any
  state read back later (temp beside the target, fsync, `os.replace` retried
  while a scanner holds it). `tests/test_atomic_io.py` fails on a new
  `with open(path, "w")` + `json.dump` of app state; user-chosen exports are
  listed there as exceptions.

## One copy per session (`src/core/single_instance.py`, 2026-12-06)

The GUI takes the named mutex `Local\\WinClientTool.SingleInstance`; a second
start brings the open window forward (by title) or says it is running, then
exits. The mutex is seen across elevation (ERROR_ACCESS_DENIED from an
unelevated start = an elevated copy). A restart that hands over passes
`--wait-for-pid <old pid>` (`admin_utils.get_restart_as_admin_command` adds
it); the self-update helper waits for the old pid itself. Headless runs
(`--unattended`, `--game-mode`, the security helper) never take it.

## Pending restart (`src/core/pending_reboot.py`)

One answer for the whole app; `windows_utils.is_reboot_pending`, the
Overview, System Health and Windows Features all ask it. A restart is NEEDED
only for CBS `RebootPending`, Windows Update `RebootRequired`, or a queued
file REPLACEMENT. `PendingFileRenameOperations` DELETIONS are not one:
OneDrive and Edge updaters queue their leftovers after every boot (measured
2026-10-10: 9 deletions three hours after a reboot), which is how the
Overview said "a restart is pending" every time the app started. Entries can
carry a `*N` prefix before `\??\`; an EMPTY destination string is what marks
a delete, so never filter empty strings out of the list (System Health did,
and every later pair shifted). The Overview finding's "Restart now…" button
confirms, then `shutdown /r /t 10` (cancellable with `shutdown /a`).

## UI Patterns

**Dark theme** — all modules use `#2d2d2d` backgrounds, `#3c3c3c` cards, `#e0e0e0` text. QSS styles in `src/ui/styles/dark.qss`.

**Error handling** — show errors in-module via `ErrorBanner` widget (`src/ui/error_banner.py`) or `QMessageBox`, not just logs.

**Loading/empty states** — wrap content in `QStackedWidget`; page 0 = content, page 1 = centered "No data — click Refresh" label.

**Confirmation dialogs** — always confirm destructive actions (delete, stop service, disable startup item, toggle Windows features).

**Admin-gated modules** — `requires_admin = True` on the module class. `ModuleRegistry.start_all()` checks `is_admin()` and disables the module if not elevated.

## Auto-Refresh System (`MainWindow`)

`MainWindow._start_module_refresh_timer()` starts a `QTimer` for modules that return a non-None interval from `get_refresh_interval()`. The timer calls `refresh_data()` if available, otherwise `on_activate()`. All timers are stopped in `closeEvent()`. The toolbar has a "Pause/Resume Refresh" toggle.

## Search System (`src/core/search_engine.py`, `src/core/search_provider.py`)

Modules return a `SearchProvider` subclass from `get_search_provider()`. The engine aggregates results from all providers and sorts by relevance. `SearchProvider` is an ABC — subclasses must implement `search(query: SearchQuery) -> List[SearchResult]` and `get_filterable_fields() -> List[FilterField]`. DiagnoseModule additionally has its own unified search bar that iterates its children's providers directly — that one does NOT use `app.search`. Its children's providers ARE registered with `app.search` as well, via `get_search_providers()`; they answer only after a tab has been opened once, because a provider is fed by `LogPane`'s `entries_loaded`.

## Event Bus (`src/core/event_bus.py`)

Pub/sub for loose coupling between modules. Use `app.event_bus.publish("topic", data)` and `subscribe("topic", handler)`. Available topics include module selection, theme changes, cleanup completions.

## Adding New Modules

In `main.py`, import and register:
```python
from modules.<name>.<module_name>_module import MyModule
app.module_registry.register(MyModule())
```

Note: EventViewer, CBS, DISM, WU, Reliability, and CrashDumps are embedded in DiagnoseModule — do NOT register them as standalone modules.

## Important Gotchas

- **Never run the WHOLE test suite from a Codex sandbox** (2026-10-21). Bitdefender's behaviour
  monitor (ATC) killed `python -m pytest tests` run as `CodexSandboxOffline` (restricted token,
  parent `codex-command-runner`) as `SuspiciousBehavior` / `ATC.Malicious`: the suite as ONE
  process discovers windows and processes, writes/hashes/back-dates/deletes thousands of files,
  sets NTFS attributes and touches the registry -- MITRE T1010/T1057/T1070/T1083/T1112/T1485/T1486
  in its record (`C:\ProgramData\Bitdefender\Bitdefender Security App\ctc\rca\*.dat`, readable as
  JSON; notifications in `events\events.db`, SQLite -- read COPIES). Nothing was quarantined; only
  that run died. The same full suite under the owner's own account did not trigger it. So: agents
  run only the test files for what they changed; the full suite runs under the owner's account.
  Never add a Bitdefender exclusion for Python to get around it -- that is the owner's decision.

- **Never walk `root.findChildren(QAction)` to decorate a pane** (2026-10-23). It returns Qt's
  INTERNAL actions too, and reading their text crashed the process natively (access violation, or
  `SystemError: Negative size passed to PyUnicode_New`) in 4 of 8 whole-module smoke runs, never
  alone. Visit `toolbar.actions()` / `menu.actions()` of the QToolBar/QMenu widgets instead
  (`modules/cleanup/help_ui.py`). Explanations: every pane starts with `ui.module_intro.module_intro`
  and `tests/test_tooltip_coverage.py` (over `tests/tooltip_baseline.json`, measured by
  `tools/tooltip_audit.py`) fails if a pane gains an unexplained control; shared help helpers live
  in `ui/help/`, never in a sibling module (that made 9 import cycles).

- **This application is English-only, deliberately.** There are zero
  `self.tr()` calls in 92,000 lines and that is a decision, not an
  oversight: it is a single-machine Windows utility with one user, and
  wrapping every string would cost more than it returns. Do NOT half-start
  it — a handful of `tr()` calls scattered through new panes is worse than
  none, because it looks like a translation path that works and does not.
  If that changes, the whole surface goes at once, with a .ts file and a
  lupdate step in the build; until then, write plain strings.

- `sys.stdout` is `None` in onefile windowed mode — guard with `hasattr(sys.stdout, 'isatty')`
- `tempfile` module must be explicitly imported — PyInstaller may miss it
- The walrus operator `:=` inside PyQt `addRow()` calls causes Python 3.12 parser failures — use separate assignment lines
- `win32serviceutil` (pywin32) requires `pythoncom.CoInitialize()` before use in worker threads; use `COMWorker` instead of `Worker` for WMI/COM operations
- Do NOT call UI-creating methods (`_load_data()`, `_setup_table()`) from `on_start` — use `on_activate` instead since `on_start` runs before `create_widget`
- **Silent exception swallowing is forbidden** — `except Exception: pass` and bare `except: pass` silently hide errors from users who see only empty results. Always log with `logger.warning()` or `logger.error()`.
- `QTableWidget.sortOrder()` does not exist in PyQt6 — use `self._table.horizontalHeader().sortIndicatorOrder()` to get the current sort direction
- **Windows 11 quirks**: CBS.log may not exist as a text file — Windows 11 stores CBS data in `CbsPersist_*.cab` files. The CBS tab uses 7z to extract from the most recent cab if the text file is absent. DISM.log similarly may not exist; DISM tab falls back to `Get-HotFix`.
- **`get_refresh_interval()` return type** must be `Optional[int]` — some modules incorrectly declare `-> int:` which breaks type checking
- **Widget subclasses** (`_ScanTab`, `_FixCard`, `_ToolCard`, `_DiskCard`) are `QWidget`, NOT `BaseModule`. They need their own `self._workers: list` and must expose a `cancel()` or `_cancel_all()` method for `on_deactivate()` to call.
- **DiagnoseModule worker tracking**: `self._workers` covers per-tab loader workers; `_active_search` (a standalone `Worker`) must be cancelled separately in `on_stop()`.
- **Timers in card helpers** — if a `_ToolCard` or card helper creates a `QTimer`, store it on the card (`card._auto_timer = timer`) so `_cancel_all_cards()` can stop it on deactivation.
- **`subprocess` with `shell=True` discipline** — every `shell=True` call in this codebase (`tweak_engine.py`'s `command`/`script` steps, `backup_service.py`'s revert commands, `software_module.py`'s uninstall strings) runs a command string that traces back to a trusted, app-owned source: a bundled JSON tweak definition, a hardcoded string, or a registry-derived value the app doesn't let the user free-type into — never raw user input interpolated into the string. Keep it that way; if a new `shell=True` call needs to include user-typed text, don't string-format it in — pass args as a list with `shell=False`, or shell-quote properly (see `core/system_restore.py`'s `description.replace("'", "''")` for the one existing case that takes user text, going through PowerShell single-quote escaping rather than `shell=True`).
- **Destructive-action confirmations** — `core/confirm.py`'s `confirm_destructive()` is scaffolding for *new* destructive actions (Yes/No, defaults to No, standard wording). Existing modules mostly hand-roll their own `QMessageBox.question()`/`.warning()` calls for this and have NOT been retrofitted — that's intentional, not an oversight; don't "clean up" the existing call sites to use the helper as a drive-by change.
- **`QTabWidget.addTab()` fires `currentChanged` synchronously for the first tab added** — if a hub-style module (see DiagnoseModule) connects `currentChanged` before populating tabs, adding the first tab immediately triggers a real (potentially slow) data load during `create_widget()`, defeating the documented lazy-load-on-`on_activate` pattern. Connect `currentChanged` *after* the `addTab()` loop.
- **Building a real `App()` at pytest collection time can return a `None` `QThreadPool`** — `QThreadPool.globalInstance()` called from module-level test code (executed during collection, before fixtures run) has been observed to come back `None` in this codebase's import graph, while the identical call inside a fixture or test function body (execution time) does not. Collection-time code should only do cheap, non-Qt-threading work (e.g. building a module class list); construct the real `App` in a fixture — see `tests/test_module_smoke.py`.

### Network Diagnostics `_ToolCard` Pattern (`src/modules/network_diagnostics/`)

Each card builder function must assign the return value to a local `card` variable BEFORE any closures that capture `nonlocal card` run:

```python
def _build_foo_card() -> _ToolCard:
    card: Optional[_ToolCard] = None  # pre-declare so closures capture it
    # ... build UI ...
    def _run_foo():
        nonlocal card
        # ... uses card._worker ...
    btn.clicked.connect(_run_foo)
    card = _ToolCard("Title", content)  # MUST be assigned before return
    return card
```

Also add `card is not None` guard in `_cancel_all_cards()`.

### PerfMon Custom Charts (`src/modules/perfmon/perfmon_charts.py`)

Charts are drawn with pure `QPainter` — no pyqtgraph or matplotlib. **PyQt6 coordinate types are strict**: `drawText`, `drawLine`, `fillRect`, and `drawEllipse` require `int` coordinates. Use `int()` casts on all computed positions.

### Cleanup Browser Scanner (`src/modules/cleanup/browser_scanner.py`)

`pathlib.Path.is_file()` does NOT accept `follow_symlinks` keyword argument. Use `entry.is_file()` without arguments.
