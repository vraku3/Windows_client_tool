"""Wi-Fi Analyzer pane: networks, the current connection, channel map and
connection history.

The reading lives in the Qt-free engines beside this file --
``wifi_scan.py`` (netsh, refusal classification, 2.4 GHz overlap) and
``wlan_events.py`` (the WLAN AutoConfig log) -- and this file only shows it.
"""
from typing import Dict, List, Optional

from PyQt6.QtCore import QThreadPool, QTimer, Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QCheckBox, QComboBox, QFrame, QHBoxLayout, QHeaderView, QLabel, QProgressBar,
    QPushButton, QScrollArea, QTabWidget, QTableWidget, QVBoxLayout, QWidget,
)

from ui.module_intro import module_intro
from ui.help.network_text import INTRO
from ui.help.network_ui import explain, explain_tabs, item_help, table_page, interface_property_help

from core.base_module import BaseModule
from core.semantic_colors import chrome, semantic
from core.module_groups import ModuleGroup
from core.table_ui import centered_item, describe_table, set_role
from core.widget_life import widget_is_valid
from core.worker import Worker, retire
from ui.table_style import apply_table_style
from ui.help.network_overview import add_glance, unreadable
from modules.wifi_analyzer import wifi_pro_tools, wifi_profile_audit, wifi_scan, wlan_events
from ui.error_banner import ErrorBanner
import logging
logger = logging.getLogger(__name__)

_NET_COLS = ["SSID", "Signal %", "Channel", "Band", "Radio", "Security",
             "Authentication", "Utilization %", "BSSID"]
_IFACE_COLS = ["Property", "Value"]
_PROFILE_COLS = ["Profile", "Rating", "Authentication", "Cipher", "Auto-connect", "Hidden SSID", "Has key"]
_HIST_COLS = ["Event", "Network", "Reason (Windows' words)", "Count",
              "Last seen", "What it means"]
_PRO_CH_COLS = ["Band", "Channel", "Congestion Score", "AP Count", "DFS", "Recommended"]
_PRO_AUDIT_COLS = ["Severity", "Issue", "SSID", "Security", "BSSID(s)", "Details"]


def _scan_all(_worker) -> Dict:
    result = wifi_scan.scan()
    history = wlan_events.read_history()
    return {"scan": result, "history": history}


def _make_table(cols: List[str], stretch: int = 0) -> QTableWidget:
    t = QTableWidget(0, len(cols))
    t.setHorizontalHeaderLabels(cols)
    apply_table_style(t, numeric_columns=[i for i, c in enumerate(cols)
                                         if c in ('Signal %', 'Channel', 'Utilization %', 'Count',
                                                  'Congestion Score', 'AP Count')],
                      date_columns=[i for i, c in enumerate(cols) if c == 'Last seen'])
    for i in range(len(cols)):
        t.horizontalHeader().setSectionResizeMode(i, QHeaderView.ResizeMode.Interactive)
        t.setColumnWidth(i, 200 if i == stretch else 120)
    t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    describe_table(t)
    return t


def _channel_line(ch: int, count: int, load: Optional[wifi_scan.ChannelLoad]) -> str:
    text = f"Ch {ch:3d}:  {count} network{'s' if count != 1 else ''}"
    if load is not None and load.adjacent:
        names = ", ".join(f"{n.get('SSID')} ch {n.get('Channel')}" for n in load.adjacent)
        text += f"  + {len(load.adjacent)} overlapping ({names})"
    if load is not None and ch not in wifi_scan.CLEAN_24GHZ_CHANNELS:
        text += "  -- not 1/6/11"
    return text


def _advice_text(advice: Optional[wifi_scan.ChannelAdvice]) -> str:
    if advice is None:
        return ""
    others = "; ".join(f"ch {c}: {n} overlapping, weight {s}"
                       for c, s, n in advice.ranking[1:])
    return (f"Least contended of 1/6/11: channel {advice.channel} "
            f"({advice.overlapping} overlapping BSSID(s), signal weight "
            f"{advice.score}). {others}. Assumes 20 MHz channels "
            f"(netsh does not report width).")


class WifiAnalyzerModule(BaseModule):
    name = "Wi-Fi Analyzer"
    icon = "📶"
    description = "Visible Wi-Fi networks, signal strength, and channel congestion"
    requires_admin = False
    group = ModuleGroup.TOOLS

    def __init__(self):
        super().__init__()
        self._widget: Optional[QWidget] = None
        self._scan_worker: Optional[Worker] = None
        self._auto_refresh_timer: Optional[QTimer] = None
        # Declared here, not only in create_widget: on_stop() runs even for a
        # module whose widget was never built, which is the normal case for a
        # composite tab nobody opened.
        self._progress = None
        self._scan_btn = None
        self._net_table = None
        self._band_layouts: Dict[str, QVBoxLayout] = {}
        self._profile_worker: Optional[Worker] = None
        self._profiles_loaded = False
        # Declared here too, for the same reason as `_progress`/`_scan_btn`
        # above: on_stop()/on_deactivate() can reach this module before its
        # widget was ever built (a composite tab nobody opened).
        self._profile_refresh_btn = None
        self._profile_status_lbl = None
        self._profile_table = None
        # Pro Optimizer & Audit state (also safe before create_widget)
        self._last_scan_networks: List[Dict] = []
        self._bg_scan_worker: Optional[Worker] = None
        self._pro_avoid_dfs_cb = None
        self._pro_rec_lbl = None
        self._pro_channel_table = None
        self._pro_audit_summary_lbl = None
        self._pro_audit_table = None
        self._pro_iface_combo = None
        self._pro_disable_bg_btn = None
        self._pro_enable_bg_btn = None
        self._pro_bg_status_lbl = None

    def create_widget(self) -> QWidget:
        outer = QWidget()
        layout = QVBoxLayout(outer)
        layout.addWidget(module_intro(INTRO["wifi"]))
        layout.setContentsMargins(8, 8, 8, 8)
        self._build_connection_card(layout)
        layout.addLayout(self._build_toolbar())

        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setFixedHeight(4)
        self._progress.hide()
        layout.addWidget(self._progress)

        self._banner = ErrorBanner()
        layout.addWidget(self._banner)

        tabs = QTabWidget()
        layout.addWidget(tabs, 1)
        self._net_table = _make_table(_NET_COLS)
        tabs.addTab(table_page(self._net_table, "Networks"), "Networks")
        tabs.addTab(self._build_iface_tab(), "Current Connection")
        tabs.addTab(self._build_channel_tab(), "Channel Map")
        tabs.addTab(self._build_history_tab(), "Connection History")
        # Saved Profiles tab -- what Windows REMEMBERS and will silently
        # rejoin, as opposed to the Networks tab above (what is currently
        # broadcasting). See wifi_profile_audit.py.
        self._profile_widget = QWidget()
        prof_layout = QVBoxLayout(self._profile_widget)
        prof_toolbar = QHBoxLayout()
        self._profile_refresh_btn = QPushButton("Refresh")
        self._profile_status_lbl = QLabel("")
        prof_toolbar.addWidget(self._profile_refresh_btn)
        prof_toolbar.addStretch()
        prof_toolbar.addWidget(self._profile_status_lbl)
        prof_layout.addLayout(prof_toolbar)
        self._profile_table = _make_table(_PROFILE_COLS)
        prof_layout.addWidget(self._profile_table, 1)
        self._profile_refresh_btn.clicked.connect(self._load_profiles)
        tabs.addTab(self._profile_widget, "Saved Profiles")
        tabs.addTab(self._build_pro_tab(), "Pro Optimizer & Audit")

        self._scan_btn.clicked.connect(self._do_scan)
        self._widget = outer
        explain_tabs(tabs, "wifi")
        explain(outer, "wifi", intro=False)
        return outer

    def _build_connection_card(self, layout):
        self._glance = add_glance(layout, [
            ('ssid', 'Current connection', 'info', 'SSID on the first connected Wi-Fi interface. Ethernet connections are not shown here.'),
            ('signal', 'Signal', 'info', 'Current Wi-Fi signal quality reported by Windows, not a throughput measurement.'),
            ('band', 'Band and channel', 'info', 'Band and channel of the connected access point, as reported by Windows.'),
            ('congestion', 'Competing radios', 'warning', 'Other visible BSSIDs on this channel; 2.4 GHz includes overlapping channels assuming 20 MHz. This is not measured airtime utilization.'),
        ])
        self._signal_bar = QProgressBar()
        self._signal_bar.setRange(0, 100)
        self._signal_bar.setFixedHeight(18)
        self._signal_bar.setFormat('Current connection signal: %p%')
        self._signal_bar.setToolTip('Signal quality from the connected interface. Hidden when Windows cannot report the signal.')
        self._signal_bar.hide()
        layout.addWidget(self._signal_bar)

    def _show_connection(self, scan):
        self._signal_bar.hide()
        if scan.interface_problem is not None:
            unreadable(self._glance, scan.interface_problem.message)
            return
        connected = [i for i in scan.interfaces if i.get('State', '').lower() == 'connected']
        if not connected:
            unreadable(self._glance, 'No connected Wi-Fi interface')
            self._glance['ssid'].set('Disconnected', f'{len(scan.interfaces)} Wi-Fi interface(s)', severity='muted')
            return
        iface = connected[0]
        self._glance['ssid'].set(iface.get('SSID') or None, iface.get('Name', 'Connected'),
                                 reason='Windows did not report the connected SSID')
        signal = str(iface.get('Signal', '')).strip().rstrip('%').strip()
        quality = int(signal) if signal.isdigit() and 0 <= int(signal) <= 100 else None
        self._glance['signal'].set(f'{quality}%' if quality is not None else None,
                                   'Strong' if quality is not None and quality >= 70 else 'Fair' if quality is not None and quality >= 40 else 'Weak',
                                   reason='Windows did not report signal quality',
                                   severity='ok' if quality is not None and quality >= 70 else 'warning')
        if quality is not None:
            self._signal_bar.setValue(quality)
            self._signal_bar.show()
        own = next((n for n in scan.networks if str(n.get('BSSID', '')).lower() == iface.get('BSSID', '').lower()
                    and iface.get('BSSID')), {})
        channel = str(iface.get('Channel') or own.get('Channel') or '')
        band = iface.get('Band') or own.get('Band') or wifi_scan.channel_to_band(channel)
        self._glance['band'].set(band or None, 'Channel ' + channel if channel else 'Channel not reported',
                                 reason='Windows did not report the band')
        self._show_congestion(scan, iface, band, channel)

    def _show_congestion(self, scan, iface, band, channel):
        if scan.problem is not None or not band or not channel.isdigit() or not iface.get('BSSID'):
            reason = scan.problem.message if scan.problem else 'Channel, band or connected BSSID unavailable'
            self._glance['congestion'].set_unreadable(reason)
            return
        own = iface['BSSID'].lower()
        distance = 4 if band == '2.4 GHz' else 0
        radios = {str(n['BSSID']).lower() for n in scan.networks
                  if n.get('BSSID') and str(n['BSSID']).lower() != own and n.get('Band') == band
                  and str(n.get('Channel', '')).isdigit()
                  and abs(int(n['Channel']) - int(channel)) <= distance}
        self._glance['congestion'].set(len(radios), 'Overlapping BSSIDs' if distance else 'Same-channel BSSIDs',
                                       severity='warning' if radios else 'ok')

    def _build_toolbar(self) -> QHBoxLayout:
        toolbar = QHBoxLayout()
        self._scan_btn = QPushButton("🔍 Scan")
        self._auto_refresh_cb = QCheckBox("Auto-refresh")
        self._auto_refresh_cb.stateChanged.connect(self._on_auto_refresh_changed)
        self._status_lbl = QLabel("Click Scan to discover networks.")
        set_role(self._status_lbl, "muted")
        toolbar.addWidget(self._scan_btn)
        toolbar.addWidget(self._auto_refresh_cb)
        toolbar.addStretch()
        toolbar.addWidget(self._status_lbl)
        return toolbar

    def _build_iface_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        self._iface_note = QLabel()
        self._iface_note.setWordWrap(True)
        self._iface_note.hide()
        lay.addWidget(self._iface_note)
        self._iface_table = _make_table(_IFACE_COLS, stretch=1)
        lay.addWidget(self._iface_table, 1)
        return page

    def _build_channel_tab(self) -> QWidget:
        area = QScrollArea()
        area.setWidgetResizable(True)
        page = QWidget()
        ch_layout = QVBoxLayout(page)
        for band in wifi_scan.BANDS:
            band_lbl = QLabel(band)
            set_role(band_lbl, "heading")
            ch_layout.addWidget(band_lbl)
            if band == "2.4 GHz":
                self._advice_lbl = QLabel()
                self._advice_lbl.setWordWrap(True)
                set_role(self._advice_lbl, "statusInfo")
                ch_layout.addWidget(self._advice_lbl)
            box = QVBoxLayout()
            ch_layout.addLayout(box)
            self._band_layouts[band] = box
        ch_layout.addStretch()
        area.setWidget(page)
        return area

    def _build_history_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        self._hist_headline = QLabel("The WLAN AutoConfig log is read on Scan.")
        self._hist_headline.setWordWrap(True)
        lay.addWidget(self._hist_headline)
        self._hist_per_ssid = QLabel()
        self._hist_per_ssid.setWordWrap(True)
        set_role(self._hist_per_ssid, "muted")
        lay.addWidget(self._hist_per_ssid)
        # One line per row; the full explanation of the selected row goes in
        # the detail label below. Word-wrapped rows came out ~130 px tall,
        # four to a screen.
        self._hist_table = _make_table(_HIST_COLS, stretch=5)
        self._hist_table.setWordWrap(False)
        self._hist_table.currentCellChanged.connect(
            lambda row, *_: self._show_history_detail(row))
        lay.addWidget(self._hist_table, 1)
        self._hist_detail = QLabel()
        self._hist_detail.setWordWrap(True)
        self._hist_detail.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        lay.addWidget(self._hist_detail)
        self._hist_groups: List[wlan_events.EventGroup] = []
        return page

    def _build_pro_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.setSpacing(8)

        # ── 1. Channel Optimizer card ───────────────────────────────────────
        opt_card = QFrame()
        opt_card.setObjectName("secPanelCard")
        opt_lay = QVBoxLayout(opt_card)
        opt_lay.setContentsMargins(10, 8, 10, 8)
        opt_lay.setSpacing(6)

        opt_hdr = QHBoxLayout()
        opt_title = QLabel("Channel Optimizer (2.4 / 5 / 6 GHz)")
        opt_title.setObjectName("secCardTitle")
        self._pro_avoid_dfs_cb = QCheckBox("Avoid DFS channels")
        self._pro_avoid_dfs_cb.setChecked(True)
        self._pro_avoid_dfs_cb.setToolTip(
            "Exclude 5 GHz DFS radar channels (52–144) when selecting the recommended channel."
        )
        self._pro_avoid_dfs_cb.toggled.connect(self._refresh_pro_channel_scores)
        opt_hdr.addWidget(opt_title)
        opt_hdr.addStretch()
        opt_hdr.addWidget(self._pro_avoid_dfs_cb)
        opt_lay.addLayout(opt_hdr)

        self._pro_rec_lbl = QLabel(
            "Run Scan to calculate optimal channels for 2.4 GHz, 5 GHz, and 6 GHz."
        )
        self._pro_rec_lbl.setObjectName("secInfoStrip")
        self._pro_rec_lbl.setWordWrap(True)
        opt_lay.addWidget(self._pro_rec_lbl)

        self._pro_channel_table = _make_table(_PRO_CH_COLS, stretch=5)
        opt_lay.addWidget(self._pro_channel_table, 1)
        lay.addWidget(opt_card, 3)

        # ── 2. Wi-Fi Security & Evil Twin Audit card ────────────────────────
        sec_card = QFrame()
        sec_card.setObjectName("secPanelCard")
        sec_lay = QVBoxLayout(sec_card)
        sec_lay.setContentsMargins(10, 8, 10, 8)
        sec_lay.setSpacing(6)

        sec_hdr = QHBoxLayout()
        sec_title = QLabel("Wi-Fi Security & Evil Twin Audit")
        sec_title.setObjectName("secCardTitle")
        self._pro_audit_summary_lbl = QLabel("Run Scan to audit visible networks.")
        set_role(self._pro_audit_summary_lbl, "muted")
        sec_hdr.addWidget(sec_title)
        sec_hdr.addStretch()
        sec_hdr.addWidget(self._pro_audit_summary_lbl)
        sec_lay.addLayout(sec_hdr)

        self._pro_audit_table = _make_table(_PRO_AUDIT_COLS, stretch=5)
        sec_lay.addWidget(self._pro_audit_table, 1)
        lay.addWidget(sec_card, 2)

        # ── 3. Gaming Anti-Stutter (Background Scan) card ───────────────────
        game_card = QFrame()
        game_card.setObjectName("secPanelCard")
        game_lay = QVBoxLayout(game_card)
        game_lay.setContentsMargins(10, 8, 10, 8)
        game_lay.setSpacing(6)

        game_hdr = QHBoxLayout()
        game_title = QLabel("Gaming Anti-Stutter (Background Scan)")
        game_title.setObjectName("secCardTitle")
        iface_lbl = QLabel("Interface:")
        set_role(iface_lbl, "muted")
        self._pro_iface_combo = QComboBox()
        self._pro_iface_combo.setEditable(True)
        self._pro_iface_combo.setMinimumWidth(160)
        self._pro_iface_combo.addItem("Wi-Fi")
        self._pro_iface_combo.setToolTip(
            "Windows wireless interface name passed to netsh wlan set autoconfig."
        )
        game_hdr.addWidget(game_title)
        game_hdr.addStretch()
        game_hdr.addWidget(iface_lbl)
        game_hdr.addWidget(self._pro_iface_combo)
        game_lay.addLayout(game_hdr)

        game_btns = QHBoxLayout()
        self._pro_disable_bg_btn = QPushButton("Disable Background Scan")
        self._pro_disable_bg_btn.setObjectName("secPrimaryBtn")
        self._pro_disable_bg_btn.setToolTip(
            "Disable WLAN AutoConfig background scanning on the selected interface to prevent periodic gaming lag spikes."
        )
        self._pro_disable_bg_btn.clicked.connect(lambda: self._set_background_scan(False))

        self._pro_enable_bg_btn = QPushButton("Re-enable Background Scan")
        self._pro_enable_bg_btn.setObjectName("compactBtn")
        self._pro_enable_bg_btn.setToolTip(
            "Re-enable WLAN AutoConfig background scanning so Windows can discover and roam to new Wi-Fi networks."
        )
        self._pro_enable_bg_btn.clicked.connect(lambda: self._set_background_scan(True))

        self._pro_bg_status_lbl = QLabel(
            "Disabling background scan stops periodic ping spikes while staying connected to your current AP."
        )
        self._pro_bg_status_lbl.setWordWrap(True)
        set_role(self._pro_bg_status_lbl, "muted")

        game_btns.addWidget(self._pro_disable_bg_btn)
        game_btns.addWidget(self._pro_enable_bg_btn)
        game_btns.addSpacing(8)
        game_btns.addWidget(self._pro_bg_status_lbl, 1)
        game_lay.addLayout(game_btns)

        lay.addWidget(game_card)
        return page

    # ── lifecycle ───────────────────────────────────────────────────────────

    def get_status_info(self) -> str:
        return "WiFi Analyzer"

    def get_refresh_interval(self) -> Optional[int]:
        return 15_000

    def refresh_data(self) -> None:
        self._do_scan()

    def on_activate(self) -> None:
        if not getattr(self, "_loaded", False):
            self._loaded = True
            self._do_scan()
        if not self._profiles_loaded:
            self._profiles_loaded = True
            self._load_profiles()

    def on_deactivate(self) -> None:
        self._stop_scan()
        self._stop_profile_load()
        self._stop_bg_scan()
        if self._auto_refresh_timer:
            self._auto_refresh_timer.stop()

    def on_start(self, app) -> None:
        self.app = app

    def on_stop(self) -> None:
        self._stop_scan()
        self._stop_profile_load()
        self._stop_bg_scan()
        if self._auto_refresh_timer:
            self._auto_refresh_timer.stop()
        self.cancel_all_workers()

    # ── scan ────────────────────────────────────────────────────────────────

    def _do_scan(self):
        self._stop_scan()
        # refresh_data() reaches here from the auto-refresh timer, which can
        # tick before this module's tab has ever been opened — there is then
        # nothing to scan into.
        if self._widget is None:
            return
        self._scan_btn.setEnabled(False)
        self._status_lbl.setText("Scanning…")
        self._progress.show()

        worker = Worker(_scan_all)
        self._scan_worker = worker
        current = lambda: self._scan_worker is worker and widget_is_valid(self._widget)
        worker.signals.result.connect(lambda data: self._on_result(data) if current() else None)
        worker.signals.error.connect(lambda err: self._on_error(err) if current() else None)
        worker.signals.finished.connect(lambda: self._on_finished() if current() else None)
        self._track_read(worker)

    def _track_read(self, worker):
        self._workers.append(worker)
        worker.signals.finished.connect(lambda: self._workers.remove(worker) if worker in self._workers else None)
        self.app.thread_pool.start(worker)

    def _stop_scan(self):
        if self._scan_worker is not None:
            retire([self._scan_worker])
            self._scan_worker = None
        # on_stop() reaches here on shutdown, and as a tab of Network
        # Diagnostics this module's widget is built lazily — so there may be
        # no UI to put back. Cancelling the worker above is the part that
        # always has to happen.
        if widget_is_valid(self._progress):
            self._progress.hide()
        if widget_is_valid(self._scan_btn):
            self._scan_btn.setEnabled(True)

    def _on_finished(self):
        if not widget_is_valid(self._scan_btn):
            return
        self._scan_btn.setEnabled(True)
        self._progress.hide()

    def _on_result(self, data: Dict):
        if not widget_is_valid(self._net_table):
            return
        scan: wifi_scan.ScanResult = data["scan"]
        self._last_scan_networks = list(scan.networks)
        self._show_connection(scan)
        self._show_networks(scan)
        self._show_interfaces(scan)
        self._show_channel_map(scan)
        self._show_history(data["history"])
        self._show_pro_tools(scan)

    # ── rendering ───────────────────────────────────────────────────────────

    def _show_networks(self, scan: wifi_scan.ScanResult) -> None:
        networks = scan.networks
        self._net_table.setRowCount(len(networks))
        for r, net in enumerate(networks):
            sig = net.get("Signal %", 0)
            sig_color = (
                QColor(semantic("success")) if sig >= 70
                else QColor(semantic("warning")) if sig >= 40
                else QColor(semantic("error"))
            )
            for c, col in enumerate(_NET_COLS):
                val = net.get(col, "")
                item = centered_item("" if val is None else str(val))
                if col == "Signal %":
                    item.setForeground(sig_color)
                elif col == "Security":
                    s_lower = str(val).lower()
                    if any(w in s_lower for w in ("open", "none", "wep")):
                        item.setForeground(QColor(semantic("error")))
                    elif any(w in s_lower for w in ("wpa3", "wpa2")):
                        item.setForeground(QColor(semantic("success")))
                elif col == "Utilization %":
                    if val == "":
                        item.setToolTip("This access point does not advertise BSS Load.")
                    else:
                        try:
                            util_num = int(str(val).strip().rstrip("%"))
                            if util_num >= 80:
                                item.setForeground(QColor(semantic("error")))
                            elif util_num >= 60:
                                item.setForeground(QColor(semantic("warning")))
                            elif util_num <= 30:
                                item.setForeground(QColor(semantic("success")))
                        except (ValueError, TypeError):
                            logger.debug("Non-numeric Wi-Fi utilization %r", val)
                elif col == "Band":
                    b_lower = str(val).lower()
                    if "5 ghz" in b_lower or "6 ghz" in b_lower:
                        item.setForeground(QColor(semantic("info")))
                self._net_table.setItem(r, c, item_help(item, self._net_table, c))

        refresh = "ON" if self._auto_refresh_cb.isChecked() else "OFF"
        if scan.problem is not None:
            self._banner.set_error(scan.problem.message)
            self._banner.setToolTip(f"netsh said: {scan.problem.detail}")
            self._status_lbl.setText(f"Scan refused or unavailable ({scan.problem.kind})")
            set_role(self._status_lbl, "statusError")
        else:
            self._banner.clear()
            self._status_lbl.setText(
                f"{len(networks)} BSSID(s) found — auto-refresh {refresh}")
            set_role(self._status_lbl, "muted")

    def _show_interfaces(self, scan: wifi_scan.ScanResult) -> None:
        rows = [(k, v) for iface in scan.interfaces for k, v in iface.items()]
        self._iface_table.setRowCount(len(rows))
        for r, (k, v) in enumerate(rows):
            for c, text in enumerate((k, v)):
                item = centered_item(text)
                item.setToolTip(interface_property_help(k, str(v)))
                self._iface_table.setItem(r, c, item)
        note, role = "", "statusWarning"
        if scan.interface_problem is not None:
            note, role = scan.interface_problem.message, "statusError"
        else:
            off = []
            for iface in scan.interfaces:
                problem = wifi_scan.radio_problem(iface)
                if problem:
                    off.append(f"{iface.get('Name', '?')}: radio {problem}")
            if off:
                note = "Radio switched off — " + "; ".join(off)
        self._iface_note.setText(note)
        set_role(self._iface_note, role)
        self._iface_note.setVisible(bool(note))

    def _show_channel_map(self, scan: wifi_scan.ScanResult) -> None:
        channel_map = wifi_scan.build_channel_map(scan.networks)
        overlap = wifi_scan.overlap_report_24ghz(scan.networks)
        mine = wifi_scan.connected_ssids(scan.interfaces)
        self._advice_lbl.setText(_advice_text(
            wifi_scan.recommend_24ghz_channel(scan.networks, mine)))
        for band, box in self._band_layouts.items():
            while box.count():
                child = box.takeAt(0)
                if child.widget():
                    child.widget().deleteLater()
            band_map = channel_map.get(band, {})
            if not band_map:
                empty = QLabel("Scan unavailable." if scan.problem
                               else "No networks detected in this band.")
                empty.setToolTip("No channel rows were returned for this band; an unavailable scan is not evidence that no access points exist.")
                set_role(empty, "muted")
                box.addWidget(empty)
                continue
            loads = {ch: overlap.get(ch) if band == "2.4 GHz" else None for ch in band_map}
            # One scale per band, so bar lengths compare across channels.
            peak = max(load.total if load is not None else band_map[ch]
                       for ch, load in loads.items())
            for ch in sorted(band_map):
                box.addWidget(self._channel_bar(ch, band_map[ch], peak, loads[ch]))

    @staticmethod
    def _channel_bar(ch: int, count: int, peak: int,
                     load: Optional[wifi_scan.ChannelLoad]) -> QProgressBar:
        bar = QProgressBar()
        total = load.total if load is not None else count
        bar.setRange(0, max(peak, 1))
        bar.setValue(total)
        bar.setFixedHeight(20)
        bar.setTextVisible(True)
        bar.setFormat(_channel_line(ch, count, load))
        bar.setToolTip("Count of visible access-point radios on this channel, including nearby overlapping channels for 2.4 GHz. Bar length is relative to the busiest channel in this band, not a signal percentage or airtime measurement; overlap assumes a narrow channel because netsh does not report width. Changing channels must be done on your router; this map only reads the scan.")
        bar.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        return bar

    def _show_history(self, history: wlan_events.HistoryResult) -> None:
        if not history.readable:
            self._hist_headline.setText(f"Could not read the connection history: {history.error}")
            set_role(self._hist_headline, "statusError")
            self._hist_per_ssid.setText("")
            self._hist_groups = []
            self._hist_table.setRowCount(0)
            self._hist_detail.setText("")
            return
        self._hist_headline.setText(wlan_events.headline(history.events))
        set_role(self._hist_headline, "statusInfo")
        per_ssid = []
        for s in wlan_events.summarise_by_ssid(history.events)[:6]:
            rate = wlan_events.failure_rate(s)
            rate_text = f", {rate:.0%} of attempts failed" if rate is not None else ""
            per_ssid.append(f"{s.ssid}: {s.connected} connected, {s.failed} failed, "
                            f"{s.disconnected} disconnected{rate_text}")
        self._hist_per_ssid.setText("   •   ".join(per_ssid))
        groups = wlan_events.group_problems(history.events)
        self._hist_groups = groups
        self._hist_table.setRowCount(len(groups))
        for r, g in enumerate(groups):
            codes = ", ".join(g.reason_codes)
            cells = [g.kind, g.ssid, g.reason, str(g.count),
                     g.last.astimezone().strftime("%Y-%m-%d %H:%M"), g.meaning]
            for c, text in enumerate(cells):
                item = centered_item(text)
                if c == 2 and codes:
                    item.setToolTip(f"ReasonCode {codes}")
                if c == 5 and text:
                    item.setToolTip(text)
                if c == 0:
                    k_lower = g.kind.lower()
                    if "fail" in k_lower or "drop" in k_lower or "error" in k_lower:
                        item.setForeground(QColor(semantic("error")))
                    elif "disconnect" in k_lower or "warn" in k_lower:
                        item.setForeground(QColor(semantic("warning")))
                    elif "connect" in k_lower:
                        item.setForeground(QColor(semantic("success")))
                elif c == 3:
                    try:
                        if int(text) > 10:
                            item.setForeground(QColor(semantic("warning")))
                    except ValueError:
                        logger.debug("Non-numeric count %r", text)
                self._hist_table.setItem(r, c, item_help(item, self._hist_table, c))
        row = self._hist_table.currentRow()
        self._show_history_detail(row if 0 <= row < len(groups) else 0)

    def _show_history_detail(self, row: int) -> None:
        if not (0 <= row < len(self._hist_groups)):
            self._hist_detail.setText("")
            return
        g = self._hist_groups[row]
        first = g.first.astimezone().strftime("%Y-%m-%d %H:%M")
        last = g.last.astimezone().strftime("%Y-%m-%d %H:%M")
        codes = f"  ReasonCode {', '.join(g.reason_codes)}." if g.reason_codes else ""
        meaning = g.meaning or "No known cause beyond Windows' own wording."
        self._hist_detail.setText(
            f"{g.kind} — {g.ssid}: {g.count}x between {first} and {last}.{codes}\n"
            f"Windows: {g.reason}\nMeaning: {meaning}")

    def _on_error(self, err: str):
        if not widget_is_valid(self._scan_btn):
            return
        self._scan_btn.setEnabled(True)
        self._progress.hide()
        self._banner.set_error(f"Scan failed: {err}")
        self._status_lbl.setText("Scan failed")
        unreadable(self._glance, str(err))
        self._signal_bar.hide()
        set_role(self._status_lbl, "statusError")

    def _on_auto_refresh_changed(self, state: int):
        enabled = state == Qt.CheckState.Checked.value
        if self._auto_refresh_timer is None:
            self._auto_refresh_timer = QTimer()
            self._auto_refresh_timer.timeout.connect(self._do_scan)
        if enabled:
            self._auto_refresh_timer.start(15_000)  # 15 seconds
        else:
            self._auto_refresh_timer.stop()

    # ── saved profile security audit ──────────────────────────────────────

    def _load_profiles(self):
        self._stop_profile_load()
        # Loaded lazily on first activation and again on demand from the
        # Refresh button -- unlike Networks, saved profiles rarely change,
        # so there is no auto-refresh timer for this tab.
        if self._widget is None:
            return
        if widget_is_valid(self._profile_refresh_btn):
            self._profile_refresh_btn.setEnabled(False)
        if widget_is_valid(self._profile_status_lbl):
            self._profile_status_lbl.setText("Reading saved Wi-Fi profiles…")

        worker = Worker(lambda _w: wifi_profile_audit.audit_profiles())
        self._profile_worker = worker
        current = lambda: self._profile_worker is worker and widget_is_valid(self._widget)
        worker.signals.result.connect(lambda data: self._on_profiles_result(data) if current() else None)
        worker.signals.error.connect(lambda err: self._on_profiles_error(err) if current() else None)
        self._track_read(worker)

    def _stop_profile_load(self):
        if self._profile_worker is not None:
            retire([self._profile_worker])
            self._profile_worker = None
        if widget_is_valid(self._profile_refresh_btn):
            self._profile_refresh_btn.setEnabled(True)

    def _on_profiles_result(self, profiles):
        if not widget_is_valid(self._profile_table):
            return
        self._profile_refresh_btn.setEnabled(True)
        if profiles is None:
            self._profile_table.setRowCount(0)
            self._profile_status_lbl.setText("Could not read saved Wi-Fi profiles (netsh refused).")
            set_role(self._profile_status_lbl, "statusError")
            return

        self._profile_table.setRowCount(len(profiles))
        for r, p in enumerate(profiles):
            if p.refused:
                cells = [p.name, "Could not read", p.reason, "", "", "", ""]
                row_color = QColor(semantic("warning"))
            else:
                rating_label = {"open": "OPEN — no encryption", "wep": "WEP — crackable",
                                 "wpa": "WPA", "wpa2": "WPA2", "wpa3": "WPA3",
                                 "unknown": "Unrecognised"}.get(p.rating, p.rating)
                cells = [
                    p.name, rating_label,
                    ", ".join(p.auth_types) or "?",
                    ", ".join(p.ciphers) or "?",
                    "Yes" if p.auto_connect else ("No" if p.auto_connect is False else "?"),
                    "Yes" if p.hidden else ("No" if p.hidden is False else "?"),
                    "Yes" if p.has_key else ("No" if p.has_key is False else "?"),
                ]
                if p.rating in ("open", "wep"):
                    row_color = QColor(semantic("error"))
                elif p.hidden:
                    row_color = QColor(semantic("warning"))
                else:
                    row_color = None
            for c, val in enumerate(cells):
                item = centered_item(str(val))
                if row_color is not None:
                    item.setForeground(row_color)
                else:
                    if c == 1:
                        if p.rating in ("wpa3", "wpa2"):
                            item.setForeground(QColor(semantic("success")))
                        elif p.rating in ("wpa",):
                            item.setForeground(QColor(semantic("warning")))
                    elif c == 4:
                        if val == "Yes":
                            item.setForeground(QColor(semantic("info")))
                        elif val == "No":
                            item.setForeground(QColor(chrome("text_muted")))
                    elif c == 6:
                        if val == "Yes":
                            item.setForeground(QColor(semantic("success")))
                        elif val == "No":
                            item.setForeground(QColor(chrome("text_muted")))
                self._profile_table.setItem(r, c, item_help(item, self._profile_table, c))

        risky = wifi_profile_audit.risky_profiles(profiles)
        hidden = wifi_profile_audit.hidden_profiles(profiles)
        unreadable = [p for p in profiles if p.refused]
        parts = [f"{len(profiles)} saved profile(s)"]
        if risky:
            parts.append(f"{len(risky)} with no real encryption (Open/WEP)")
        if hidden:
            parts.append(f"{len(hidden)} hidden-SSID (probes when out of range)")
        if unreadable:
            parts.append(f"{len(unreadable)} could not be read")
        self._profile_status_lbl.setText(" — ".join(parts))
        set_role(self._profile_status_lbl, "statusError" if (risky or unreadable) else
                 ("statusWarning" if hidden else "statusSuccess"))

    def _on_profiles_error(self, err: str):
        if widget_is_valid(self._profile_refresh_btn):
            self._profile_refresh_btn.setEnabled(True)
        if widget_is_valid(self._profile_status_lbl):
            self._profile_status_lbl.setText(f"Error: {err}")
            set_role(self._profile_status_lbl, "statusError")

    # ── Pro Optimizer, Security Audit & Gaming Anti-Stutter ───────────────

    def _show_pro_tools(self, scan: wifi_scan.ScanResult) -> None:
        self._refresh_pro_channel_scores()
        self._show_pro_security_audit(scan.networks)
        self._update_pro_interfaces(scan.interfaces)

    def _refresh_pro_channel_scores(self) -> None:
        if not widget_is_valid(self._pro_channel_table) or not widget_is_valid(self._pro_rec_lbl):
            return
        avoid_dfs = bool(self._pro_avoid_dfs_cb.isChecked()) if widget_is_valid(self._pro_avoid_dfs_cb) else True
        scored = wifi_pro_tools.score_wifi_channels(self._last_scan_networks, avoid_dfs=avoid_dfs)

        rec_parts: List[str] = []
        rows: List[wifi_pro_tools.ChannelScore] = []
        for band in wifi_pro_tools.BANDS:
            band_scores = scored.get(band, [])
            best = next((s for s in band_scores if s.recommended), None)
            if best is not None:
                dfs_tag = " (DFS)" if best.is_dfs else ""
                ap_word = "AP" if best.ap_count == 1 else "APs"
                rec_parts.append(
                    f"{band}: Ch {best.channel}{dfs_tag} "
                    f"(score {best.congestion_score:.1f}, {best.ap_count} {ap_word})"
                )
            ordered = sorted(
                band_scores,
                key=lambda s: (0 if s.recommended else 1, s.congestion_score, s.channel),
            )
            rows.extend(ordered)

        if rec_parts:
            self._pro_rec_lbl.setText("Recommended Optimal Channels — " + "   |   ".join(rec_parts))
        else:
            self._pro_rec_lbl.setText("No channel scores available.")

        self._pro_channel_table.setRowCount(len(rows))
        for r, s in enumerate(rows):
            cells = [
                s.band,
                str(s.channel),
                f"{s.congestion_score:.1f}",
                str(s.ap_count),
                "Yes (DFS)" if s.is_dfs else "No",
                "★ Recommended" if s.recommended else "",
            ]
            for c, text in enumerate(cells):
                item = centered_item(text)
                if c == 0 and s.band in (wifi_pro_tools.BAND_5, wifi_pro_tools.BAND_6):
                    item.setForeground(QColor(semantic("info")))
                elif c == 2:
                    if s.congestion_score == 0.0:
                        item.setForeground(QColor(semantic("success")))
                    elif s.congestion_score >= 150.0:
                        item.setForeground(QColor(semantic("error")))
                    elif s.congestion_score >= 60.0:
                        item.setForeground(QColor(semantic("warning")))
                elif c == 4 and s.is_dfs:
                    item.setForeground(QColor(semantic("warning")))
                elif c == 5 and s.recommended:
                    item.setForeground(QColor(semantic("success")))
                self._pro_channel_table.setItem(r, c, item_help(item, self._pro_channel_table, c))

    def _show_pro_security_audit(self, networks: List[Dict]) -> None:
        if not widget_is_valid(self._pro_audit_table) or not widget_is_valid(self._pro_audit_summary_lbl):
            return
        findings = wifi_pro_tools.audit_wifi_security(networks)
        self._pro_audit_table.setRowCount(len(findings))
        for r, f in enumerate(findings):
            issue_type = f.get("issue_type", "")
            issue_label = "Evil Twin" if issue_type == "evil_twin" else "Weak Security"
            severity = str(f.get("severity", "")).upper()
            cells = [
                severity,
                issue_label,
                str(f.get("ssid", "")),
                str(f.get("security", "")),
                str(f.get("bssid", "")),
                str(f.get("reason", "")),
            ]
            row_color = (
                QColor(semantic("error"))
                if issue_type == "evil_twin" or severity == "CRITICAL"
                else QColor(semantic("warning"))
            )
            for c, text in enumerate(cells):
                item = centered_item(text)
                if c in (0, 1, 3):
                    item.setForeground(row_color)
                if c == 5 and text:
                    item.setToolTip(text)
                self._pro_audit_table.setItem(r, c, item_help(item, self._pro_audit_table, c))

        if not findings:
            self._pro_audit_summary_lbl.setText(
                "No weak encryption (Open/WEP/WPA-TKIP) or Evil Twin anomalies detected."
            )
            set_role(self._pro_audit_summary_lbl, "statusSuccess")
        else:
            twins = sum(1 for f in findings if f.get("issue_type") == "evil_twin")
            weak = len(findings) - twins
            parts = []
            if twins:
                parts.append(f"{twins} Evil Twin")
            if weak:
                parts.append(f"{weak} weak security")
            self._pro_audit_summary_lbl.setText(
                f"{len(findings)} finding(s): " + ", ".join(parts)
            )
            has_critical = any(
                f.get("severity") == "critical" or f.get("issue_type") == "evil_twin"
                for f in findings
            )
            set_role(
                self._pro_audit_summary_lbl,
                "statusError" if has_critical else "statusWarning",
            )

    def _update_pro_interfaces(self, interfaces: List[Dict]) -> None:
        if not widget_is_valid(self._pro_iface_combo):
            return
        names = [
            str(i.get("Name", "")).strip()
            for i in (interfaces or [])
            if str(i.get("Name", "")).strip()
        ]
        if not names:
            return
        connected = next(
            (str(i.get("Name", "")).strip() for i in interfaces
             if str(i.get("State", "")).lower() == "connected" and str(i.get("Name", "")).strip()),
            names[0],
        )
        current = self._pro_iface_combo.currentText().strip()
        self._pro_iface_combo.blockSignals(True)
        self._pro_iface_combo.clear()
        for name in dict.fromkeys(names):
            self._pro_iface_combo.addItem(name)
        target = current if current in names else connected
        idx = self._pro_iface_combo.findText(target)
        if idx >= 0:
            self._pro_iface_combo.setCurrentIndex(idx)
        self._pro_iface_combo.blockSignals(False)

    def _set_background_scan(self, enable: bool) -> None:
        if self._widget is None or not widget_is_valid(self._pro_bg_status_lbl):
            return
        iface = (
            self._pro_iface_combo.currentText().strip()
            if widget_is_valid(self._pro_iface_combo)
            else "Wi-Fi"
        )
        if not iface:
            self._pro_bg_status_lbl.setText("Enter or select a Wi-Fi interface name first.")
            set_role(self._pro_bg_status_lbl, "statusError")
            return

        self._stop_bg_scan()
        if widget_is_valid(self._pro_disable_bg_btn):
            self._pro_disable_bg_btn.setEnabled(False)
        if widget_is_valid(self._pro_enable_bg_btn):
            self._pro_enable_bg_btn.setEnabled(False)
        verb = "Re-enabling" if enable else "Disabling"
        self._pro_bg_status_lbl.setText(f"{verb} background scan on '{iface}'…")
        set_role(self._pro_bg_status_lbl, "statusInfo")

        worker = Worker(lambda _w: wifi_pro_tools.set_wifi_background_scan(iface, enable))
        self._bg_scan_worker = worker
        current = lambda: self._bg_scan_worker is worker and widget_is_valid(self._widget)
        worker.signals.result.connect(
            lambda res: self._on_bg_scan_result(res, enable) if current() else None
        )
        worker.signals.error.connect(
            lambda err: self._on_bg_scan_error(err) if current() else None
        )
        worker.signals.finished.connect(
            lambda: self._workers.remove(worker) if worker in self._workers else None
        )
        self._workers.append(worker)
        QThreadPool.globalInstance().start(worker)

    def _stop_bg_scan(self) -> None:
        if self._bg_scan_worker is not None:
            retire([self._bg_scan_worker])  # keeps it alive until its own finished
            self._bg_scan_worker = None
        if widget_is_valid(self._pro_disable_bg_btn):
            self._pro_disable_bg_btn.setEnabled(True)
        if widget_is_valid(self._pro_enable_bg_btn):
            self._pro_enable_bg_btn.setEnabled(True)

    def _on_bg_scan_result(self, res, enable: bool) -> None:
        if widget_is_valid(self._pro_disable_bg_btn):
            self._pro_disable_bg_btn.setEnabled(True)
        if widget_is_valid(self._pro_enable_bg_btn):
            self._pro_enable_bg_btn.setEnabled(True)
        if not widget_is_valid(self._pro_bg_status_lbl):
            return
        ok, msg = res
        self._pro_bg_status_lbl.setText(msg)
        set_role(self._pro_bg_status_lbl, "statusSuccess" if ok else "statusError")

    def _on_bg_scan_error(self, err: str) -> None:
        if widget_is_valid(self._pro_disable_bg_btn):
            self._pro_disable_bg_btn.setEnabled(True)
        if widget_is_valid(self._pro_enable_bg_btn):
            self._pro_enable_bg_btn.setEnabled(True)
        if widget_is_valid(self._pro_bg_status_lbl):
            self._pro_bg_status_lbl.setText(f"Failed: {err}")
            set_role(self._pro_bg_status_lbl, "statusError")
