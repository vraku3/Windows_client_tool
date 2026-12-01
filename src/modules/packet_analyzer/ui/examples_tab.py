"""Examples & Filter Cheat Sheet Tab: 8 built-in interactive traces + searchable filter reference."""
from __future__ import annotations

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from PyQt6.QtCore import Qt

from modules.packet_analyzer.examples.generator import SAMPLE_TRACES
from modules.packet_analyzer.filters.catalog import FILTER_FIELDS, SHORTCUT_MACROS


class ExamplesGuideTab(QWidget):
    """Interactive built-in sample traces + searchable Filter & Shortcut Cheat Sheet."""

    load_sample_requested = pyqtSignal(str)
    export_sample_requested = pyqtSignal(str)
    try_filter_requested = pyqtSignal(str)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left pane: Built-in Interactive Sample Traces
        left = QWidget()
        llay = QVBoxLayout(left)
        llay.setContentsMargins(2, 2, 4, 2)
        hdr = QLabel("Built-in Common Trace Examples (Click to Load & Inspect)")
        hdr.setObjectName("secSectionTitle")
        llay.addWidget(hdr)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setAccessibleName("Built-in Sample Traces List")
        body = QWidget()
        blay = QVBoxLayout(body)
        blay.setContentsMargins(0, 0, 4, 0)
        blay.setSpacing(8)

        for spec in SAMPLE_TRACES:
            card = QFrame()
            card.setObjectName("paSampleCard")
            clay = QVBoxLayout(card)
            clay.setContentsMargins(10, 8, 10, 8)
            clay.setSpacing(4)

            top = QHBoxLayout()
            t_lbl = QLabel(f"[{spec.category}]  {spec.title}")
            t_lbl.setObjectName("secCardTitle")
            t_lbl.setWordWrap(True)
            top.addWidget(t_lbl, 1)

            load_btn = QPushButton("Load Trace")
            load_btn.setObjectName("secPrimaryBtn")
            load_btn.setToolTip(f"Load the '{spec.title}' sample capture into the Packets & Findings tabs")
            load_btn.clicked.connect(lambda _c=False, sid=spec.id: self.load_sample_requested.emit(sid))
            top.addWidget(load_btn)

            exp_btn = QPushButton("Save .pcapng")
            exp_btn.setObjectName("compactBtn")
            exp_btn.setToolTip(f"Export the '{spec.title}' sample trace as a real .pcapng file to open in Wireshark or share")
            exp_btn.clicked.connect(lambda _c=False, sid=spec.id: self.export_sample_requested.emit(sid))
            top.addWidget(exp_btn)
            clay.addLayout(top)

            d_lbl = QLabel(spec.description)
            d_lbl.setObjectName("controlDescription")
            d_lbl.setWordWrap(True)
            clay.addWidget(d_lbl)

            hint_lbl = QLabel(f"Try filters:  {',  '.join(spec.suggested_filters)}")
            hint_lbl.setObjectName("controlReason")
            hint_lbl.setWordWrap(True)
            clay.addWidget(hint_lbl)
            blay.addWidget(card)

        blay.addStretch(1)
        scroll.setWidget(body)
        llay.addWidget(scroll, 1)
        splitter.addWidget(left)

        # Right pane: Searchable Filter & Shortcut Reference
        right = QWidget()
        rlay = QVBoxLayout(right)
        rlay.setContentsMargins(4, 2, 2, 2)
        rhdr = QLabel("Filter & Shortcut Cheat Sheet (Every Filter Described)")
        rhdr.setObjectName("secSectionTitle")
        rlay.addWidget(rhdr)

        self._search = QLineEdit()
        self._search.setPlaceholderText("Search filters or shortcuts by name or plain-English description...")
        self._search.setToolTip("Search all built-in filter fields and shortcuts")
        self._search.setAccessibleName("Filter Cheat Sheet Search")
        self._search.textChanged.connect(self._render_cheat_sheet)
        rlay.addWidget(self._search)

        self._table = QTableWidget(0, 4)
        self._table.setCornerButtonEnabled(False)
        self._table.setHorizontalHeaderLabels(["Filter / Shortcut", "Category", "Plain-English Description", "Example"])
        for c, tip in enumerate((
            "Filter field name or shortcut macro",
            "Protocol or category",
            "What this filter matches in plain English",
            "Click Try or double-click any row to apply this example filter",
        )):
            hi = self._table.horizontalHeaderItem(c)
            if hi is not None:
                hi.setToolTip(tip)
        hh = self._table.horizontalHeader()
        if hh is not None:
            hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setAlternatingRowColors(True)
        self._table.setAccessibleName("Filter Cheat Sheet Table")
        self._table.setToolTip("Double-click any row to try its example filter on the current capture")
        self._table.cellDoubleClicked.connect(self._on_row_double_clicked)
        rlay.addWidget(self._table, 1)

        try_btn = QPushButton("Try Selected Example Filter")
        try_btn.setObjectName("compactBtn")
        try_btn.setToolTip("Apply the selected row's example filter to the Packets tab")
        try_btn.clicked.connect(self._on_try_selected)
        rlay.addWidget(try_btn)

        # Quick "What Does This Error Code Mean?" Lookup
        err_hdr = QLabel("Quick Error Code Lookup (ICMP / DNS / HTTP / TLS / SMB)")
        err_hdr.setObjectName("secSectionTitle")
        rlay.addWidget(err_hdr)

        self._err_lookup = QLineEdit()
        self._err_lookup.setPlaceholderText("Type an error code (e.g. NXDOMAIN, 502, 45, 0xC0000022, Type 3 Code 4)...")
        self._err_lookup.setToolTip("Instantly look up what any common network error code means in plain English")
        self._err_lookup.setAccessibleName("Error Code Lookup Input")
        self._err_lookup.textChanged.connect(self._on_error_lookup)
        rlay.addWidget(self._err_lookup)

        self._err_result = QLabel("Enter a code above for an instant plain-English explanation.")
        self._err_result.setObjectName("controlDescription")
        self._err_result.setWordWrap(True)
        rlay.addWidget(self._err_result)

        ports_hdr = QLabel("Gaming & Windows Quick Port Reference")
        ports_hdr.setObjectName("secSectionTitle")
        rlay.addWidget(ports_hdr)

        ports_ref = QLabel(
            "DNS: UDP/TCP 53  |  DHCP: UDP 67/68  |  HTTP/HTTPS/QUIC: 80/443  |  SMB/NAS: TCP 445  |  "
            "RDP: TCP/UDP 3389  |  NTP: UDP 123  |  STUN/Discord Voice: UDP 3478, 50000-65535  |  "
            "Steam: UDP 27000-27036  |  Valorant: UDP 7000-8000  |  Xbox/CoD: UDP 3074  |  WireGuard: UDP 51820"
        )
        ports_ref.setObjectName("controlReason")
        ports_ref.setWordWrap(True)
        rlay.addWidget(ports_ref)

        splitter.addWidget(right)
        splitter.setSizes([500, 500])
        root.addWidget(splitter, 1)

        self._rows: list[tuple[str, str, str, str]] = []
        for sc in SHORTCUT_MACROS:
            self._rows.append((sc.name, f"Shortcut ({sc.category})", f"{sc.description}  [-> {sc.canonical}]", sc.example))
        for fm in FILTER_FIELDS:
            ex = fm.examples[0] if fm.examples else fm.name
            self._rows.append((fm.name, fm.category, fm.description, ex))
        self._render_cheat_sheet()

    def _render_cheat_sheet(self) -> None:
        q = self._search.text().strip().lower()
        shown = [r for r in self._rows if not q or q in " ".join(r).lower()]
        self._table.setRowCount(len(shown))
        for row_idx, vals in enumerate(shown):
            for col_idx, val in enumerate(vals):
                it = QTableWidgetItem(val)
                it.setToolTip(val)
                self._table.setItem(row_idx, col_idx, it)

    def _on_row_double_clicked(self, row: int, _col: int) -> None:
        it = self._table.item(row, 3)
        if it is not None and it.text().strip():
            self.try_filter_requested.emit(it.text().strip())

    def _on_try_selected(self) -> None:
        r = self._table.currentRow()
        if r >= 0:
            self._on_row_double_clicked(r, 3)

    def _on_error_lookup(self, text: str) -> None:
        q = text.strip().lower()
        if not q:
            self._err_result.setText("Enter a code above for an instant plain-English explanation.")
            return
        glossary = (
            ("nxdomain", "DNS RCODE 3 (NXDOMAIN): Domain name does not exist (typo, ad-blocker/Pi-hole, or HOSTS block)."),
            ("servfail", "DNS RCODE 2 (SERVFAIL): Your DNS server failed internally or timed out contacting upstream."),
            ("refused", "DNS RCODE 5 (REFUSED): DNS server explicitly refused your query (policy/ACL)."),
            ("type 3 code 3", "ICMP Port Unreachable: Target UDP port is closed or blocked by a firewall."),
            ("type 3 code 4", "ICMP Fragmentation Needed: Packet exceeded link MTU (common on VPN/PPPoE — lower MTU)."),
            ("type 11", "ICMP Time Exceeded: Packet TTL reached 0 in transit (normal for tracert, or a routing loop)."),
            ("401", "HTTP 401 Unauthorized: Missing or expired login credentials / auth token."),
            ("403", "HTTP 403 Forbidden: Server understood request but denied permission."),
            ("404", "HTTP 404 Not Found: Requested URL/resource does not exist on the server."),
            ("429", "HTTP 429 Too Many Requests: Rate-limited by the server/API."),
            ("500", "HTTP 500 Internal Server Error: Crash or bug on the remote web/API server."),
            ("502", "HTTP 502 Bad Gateway: Reverse proxy/CDN got an invalid response from upstream backend."),
            ("503", "HTTP 503 Service Unavailable: Server is overloaded or down for maintenance."),
            ("40", "TLS Alert 40 (handshake_failure): Client & server share no compatible TLS version or cipher suite."),
            ("42", "TLS Alert 42 (bad_certificate): Server certificate is corrupt or invalid."),
            ("45", "TLS Alert 45 (certificate_expired): Server cert expired OR your Windows clock is wrong!"),
            ("48", "TLS Alert 48 (unknown_ca): Certificate signed by untrusted CA (self-signed or AV HTTPS scanning)."),
            ("0xc0000022", "SMB2 STATUS_ACCESS_DENIED: Wrong NAS/share credentials or missing NTFS folder permissions."),
            ("0xc000006d", "SMB2 STATUS_LOGON_FAILURE: Invalid username or password for Windows/NAS share."),
            ("0xc00000cc", "SMB2 STATUS_BAD_NETWORK_NAME: Shared folder name does not exist on the target host."),
        )
        hits = [desc for key, desc in glossary if q in key or q in desc.lower()]
        if hits:
            self._err_result.setText("\n".join(hits[:3]))
        else:
            self._err_result.setText(f"No built-in glossary match for '{text.strip()}'. Try NXDOMAIN, 404, 502, 45, Type 3 Code 4, or 0xC0000022.")
