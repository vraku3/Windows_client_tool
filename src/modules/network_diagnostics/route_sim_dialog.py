"""Route Decision Simulator & Static Route Manager dialog.

Strictly standalone Windows 10/11 client / workgroup scope.
Zero inline stylesheets — uses shared QSS objectName roles and
`core.table_ui.set_role()`. Never imports `pythoncom` at top-level.
"""
from __future__ import annotations

import ipaddress
import logging
import subprocess
from typing import List, Optional, Tuple

from PyQt6.QtCore import QThreadPool
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from core.table_ui import set_role
from core.widget_life import widget_is_valid
from core.worker import Worker, retire
from modules.network_diagnostics import route_pro

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = 0x08000000


def fetch_ipv4_routes(timeout: int = 15) -> Tuple[bool, List[route_pro.RouteEntry], str]:
    """Run ``route print -4`` and parse the IPv4 Active Routes table."""
    try:
        proc = subprocess.run(
            ["route", "print", "-4"],
            capture_output=True,
            text=True,
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("route print -4 failed: %s", exc)
        return False, [], f"Failed to run route print -4: {exc}"

    output = proc.stdout or ""
    if proc.returncode != 0 and not output.strip():
        err = (proc.stderr or "").strip() or f"route print -4 exited with code {proc.returncode}."
        return False, [], err

    routes = route_pro.parse_route_print_ipv4(output)
    return True, routes, ""


class RouteSimulatorDialog(QDialog):
    """Dialog combining the IPv4 Route Decision Simulator and Static Route Manager."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Route Decision Simulator & Static Route Manager")
        self.setMinimumWidth(640)
        self._workers: List[Worker] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(12)

        # ── Top Section: Route Decision Simulator ───────────────────────────
        sim_frame = QFrame(self)
        sim_frame.setObjectName("secInfoStrip")
        sim_lay = QVBoxLayout(sim_frame)
        sim_lay.setContentsMargins(12, 10, 12, 10)
        sim_lay.setSpacing(8)

        sim_title = QLabel("Route Decision Simulator", sim_frame)
        sim_title.setObjectName("secCardTitle")
        sim_lay.addWidget(sim_title)

        sim_hint = QLabel(
            "Enter any IPv4 address to see which active Windows route wins "
            "(longest prefix match, then lowest metric).",
            sim_frame,
        )
        set_role(sim_hint, "muted")
        sim_hint.setWordWrap(True)
        sim_lay.addWidget(sim_hint)

        input_row = QHBoxLayout()
        input_row.setSpacing(8)
        target_lbl = QLabel("Target IPv4:", sim_frame)
        self.target_input = QLineEdit(sim_frame)
        self.target_input.setObjectName("mono")
        self.target_input.setPlaceholderText("e.g. 1.1.1.1 or 192.168.1.50")
        self.target_input.returnPressed.connect(self.simulate)

        self.simulate_btn = QPushButton("Simulate", sim_frame)
        self.simulate_btn.setObjectName("secPrimaryBtn")
        self.simulate_btn.clicked.connect(self.simulate)

        input_row.addWidget(target_lbl)
        input_row.addWidget(self.target_input, 1)
        input_row.addWidget(self.simulate_btn)
        sim_lay.addLayout(input_row)

        self.sim_status_label = QLabel(
            "Ready — enter an IPv4 address and click Simulate.",
            sim_frame,
        )
        set_role(self.sim_status_label, "muted")
        self.sim_status_label.setWordWrap(True)
        sim_lay.addWidget(self.sim_status_label)

        result_box = QFrame(sim_frame)
        result_box.setObjectName("secCategoryBar")
        res_grid = QGridLayout(result_box)
        res_grid.setContentsMargins(10, 8, 10, 8)
        res_grid.setHorizontalSpacing(14)
        res_grid.setVerticalSpacing(6)

        lbl_dest = QLabel("Destination / Prefix:", result_box)
        set_role(lbl_dest, "muted")
        self.res_dest_label = QLabel("—", result_box)
        self.res_dest_label.setObjectName("mono")

        lbl_gw = QLabel("Gateway:", result_box)
        set_role(lbl_gw, "muted")
        self.res_gateway_label = QLabel("—", result_box)
        self.res_gateway_label.setObjectName("mono")

        lbl_iface = QLabel("Interface IP:", result_box)
        set_role(lbl_iface, "muted")
        self.res_iface_label = QLabel("—", result_box)
        self.res_iface_label.setObjectName("mono")

        lbl_metric = QLabel("Metric:", result_box)
        set_role(lbl_metric, "muted")
        self.res_metric_label = QLabel("—", result_box)
        self.res_metric_label.setObjectName("mono")

        res_grid.addWidget(lbl_dest, 0, 0)
        res_grid.addWidget(self.res_dest_label, 0, 1)
        res_grid.addWidget(lbl_gw, 0, 2)
        res_grid.addWidget(self.res_gateway_label, 0, 3)
        res_grid.addWidget(lbl_iface, 1, 0)
        res_grid.addWidget(self.res_iface_label, 1, 1)
        res_grid.addWidget(lbl_metric, 1, 2)
        res_grid.addWidget(self.res_metric_label, 1, 3)
        res_grid.setColumnStretch(1, 1)
        res_grid.setColumnStretch(3, 1)
        sim_lay.addWidget(result_box)

        root.addWidget(sim_frame)

        # ── Bottom Section: Static Route Manager (VPN Split-Tunnel Helper) ──
        mgr_frame = QFrame(self)
        mgr_frame.setObjectName("secInfoStrip")
        mgr_lay = QVBoxLayout(mgr_frame)
        mgr_lay.setContentsMargins(12, 10, 12, 10)
        mgr_lay.setSpacing(8)

        mgr_title = QLabel("Static Route Manager (VPN Split-Tunnel Helper)", mgr_frame)
        mgr_title.setObjectName("secCardTitle")
        mgr_lay.addWidget(mgr_title)

        mgr_hint = QLabel(
            "Add or remove IPv4 static routes using route.exe (Administrator privileges required).",
            mgr_frame,
        )
        set_role(mgr_hint, "muted")
        mgr_hint.setWordWrap(True)
        mgr_lay.addWidget(mgr_hint)

        form = QGridLayout()
        form.setHorizontalSpacing(10)
        form.setVerticalSpacing(8)

        self.dest_input = QLineEdit(mgr_frame)
        self.dest_input.setObjectName("mono")
        self.dest_input.setPlaceholderText("e.g. 10.8.0.0")

        self.mask_input = QLineEdit("255.255.255.0", mgr_frame)
        self.mask_input.setObjectName("mono")
        self.mask_input.setPlaceholderText("255.255.255.0")

        self.gateway_input = QLineEdit(mgr_frame)
        self.gateway_input.setObjectName("mono")
        self.gateway_input.setPlaceholderText("e.g. 192.168.1.1")

        self.metric_spin = QSpinBox(mgr_frame)
        self.metric_spin.setRange(1, 9999)
        self.metric_spin.setValue(10)

        self.persistent_cb = QCheckBox("Persistent (-p, survives reboot)", mgr_frame)
        self.persistent_cb.setChecked(True)

        form.addWidget(QLabel("Destination IP:", mgr_frame), 0, 0)
        form.addWidget(self.dest_input, 0, 1)
        form.addWidget(QLabel("Netmask:", mgr_frame), 0, 2)
        form.addWidget(self.mask_input, 0, 3)

        form.addWidget(QLabel("Gateway:", mgr_frame), 1, 0)
        form.addWidget(self.gateway_input, 1, 1)
        form.addWidget(QLabel("Metric:", mgr_frame), 1, 2)
        form.addWidget(self.metric_spin, 1, 3)

        form.addWidget(self.persistent_cb, 2, 0, 1, 4)
        form.setColumnStretch(1, 1)
        form.setColumnStretch(3, 1)
        mgr_lay.addLayout(form)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.add_btn = QPushButton("Add Route", mgr_frame)
        self.add_btn.setObjectName("secPrimaryBtn")
        self.add_btn.clicked.connect(self.add_route)

        self.delete_btn = QPushButton("Delete Route", mgr_frame)
        self.delete_btn.setObjectName("compactBtn")
        self.delete_btn.clicked.connect(self.delete_route)

        btn_row.addWidget(self.add_btn)
        btn_row.addWidget(self.delete_btn)
        btn_row.addStretch(1)
        mgr_lay.addLayout(btn_row)

        self.route_status_label = QLabel("", mgr_frame)
        set_role(self.route_status_label, "muted")
        self.route_status_label.setWordWrap(True)
        mgr_lay.addWidget(self.route_status_label)

        root.addWidget(mgr_frame)

        # ── Footer ──────────────────────────────────────────────────────────
        footer = QHBoxLayout()
        footer.addStretch(1)
        self.close_btn = QPushButton("Close", self)
        self.close_btn.setObjectName("compactBtn")
        self.close_btn.clicked.connect(self.accept)
        footer.addWidget(self.close_btn)
        root.addLayout(footer)

    # ── Route Simulation ────────────────────────────────────────────────────

    def _clear_sim_fields(self) -> None:
        self.res_dest_label.setText("—")
        self.res_gateway_label.setText("—")
        self.res_iface_label.setText("—")
        self.res_metric_label.setText("—")

    def apply_simulation_result(
        self,
        target_ip: str,
        entry: Optional[route_pro.RouteEntry],
        route_count: int = 0,
        error: str = "",
    ) -> None:
        """Render the winning route (or error/no-match state) into the dialog."""
        if not widget_is_valid(self):
            return
        self.simulate_btn.setEnabled(True)

        if error:
            self._clear_sim_fields()
            self.sim_status_label.setText(error)
            set_role(self.sim_status_label, "statusError")
            return

        if entry is None:
            self._clear_sim_fields()
            self.sim_status_label.setText(
                f"No matching IPv4 route found for {target_ip} "
                f"(checked {route_count} active routes)."
            )
            set_role(self.sim_status_label, "statusWarning")
            return

        self.res_dest_label.setText(f"{entry.destination}/{entry.prefix_len} ({entry.netmask})")
        self.res_gateway_label.setText(entry.gateway)
        self.res_iface_label.setText(entry.interface_ip)
        self.res_metric_label.setText(str(entry.metric))
        self.sim_status_label.setText(
            f"Winning route for {target_ip} (evaluated {route_count} active routes)."
        )
        set_role(self.sim_status_label, "statusSuccess")

    def simulate(self) -> None:
        """Run ``route print -4`` + route decision simulation on a background Worker."""
        target = self.target_input.text().strip()
        if not target:
            self._clear_sim_fields()
            self.sim_status_label.setText("Please enter a target IPv4 address.")
            set_role(self.sim_status_label, "statusWarning")
            return

        try:
            ipaddress.IPv4Address(target)
        except ValueError:
            self._clear_sim_fields()
            self.sim_status_label.setText(f"Invalid IPv4 address: {target!r}")
            set_role(self.sim_status_label, "statusError")
            return

        self.simulate_btn.setEnabled(False)
        self.sim_status_label.setText(f"Simulating route decision for {target}…")
        set_role(self.sim_status_label, "statusInfo")

        def _work(worker: Worker):
            if worker.is_cancelled:
                return None
            ok, routes, err = fetch_ipv4_routes()
            if worker.is_cancelled:
                return None
            if not ok:
                return (target, None, 0, err)
            winner = route_pro.simulate_route_decision(target, routes)
            return (target, winner, len(routes), "")

        w = Worker(_work)
        w.signals.result.connect(self._on_sim_result)
        w.signals.error.connect(self._on_sim_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_sim_result(self, payload) -> None:
        if not widget_is_valid(self) or payload is None:
            return
        target, winner, count, err = payload
        self.apply_simulation_result(target, winner, route_count=count, error=err)

    def _on_sim_error(self, message: str) -> None:
        if not widget_is_valid(self):
            return
        self.apply_simulation_result("", None, error=f"Simulation failed: {message}")

    # ── Static Route Management ─────────────────────────────────────────────

    def _set_route_busy(self, busy: bool) -> None:
        self.add_btn.setEnabled(not busy)
        self.delete_btn.setEnabled(not busy)

    def _apply_route_action_result(self, action: str, ok: bool, message: str) -> None:
        if not widget_is_valid(self):
            return
        self._set_route_busy(False)
        prefix = f"{action} succeeded" if ok else f"{action} failed"
        detail = f": {message}" if message else "."
        self.route_status_label.setText(f"{prefix}{detail}")
        set_role(self.route_status_label, "statusSuccess" if ok else "statusError")

    def add_route(self) -> None:
        """Add a static IPv4 route via ``route_pro.add_static_route`` on a Worker."""
        dest = self.dest_input.text().strip()
        mask = self.mask_input.text().strip()
        gateway = self.gateway_input.text().strip()
        metric = int(self.metric_spin.value())
        persistent = self.persistent_cb.isChecked()

        self._set_route_busy(True)
        self.route_status_label.setText(
            f"Adding {'persistent ' if persistent else ''}route {dest}/{mask} via {gateway}…"
        )
        set_role(self.route_status_label, "statusInfo")

        def _work(worker: Worker):
            if worker.is_cancelled:
                return None
            ok, msg = route_pro.add_static_route(
                dest,
                mask,
                gateway,
                metric=metric,
                persistent=persistent,
            )
            return ("Add Route", ok, msg)

        w = Worker(_work)
        w.signals.result.connect(self._on_route_action_result)
        w.signals.error.connect(lambda err: self._on_route_action_error("Add Route", err))
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def delete_route(self) -> None:
        """Delete a static IPv4 route via ``route_pro.delete_static_route`` on a Worker."""
        dest = self.dest_input.text().strip()
        mask = self.mask_input.text().strip()

        self._set_route_busy(True)
        self.route_status_label.setText(f"Deleting route {dest}…")
        set_role(self.route_status_label, "statusInfo")

        def _work(worker: Worker):
            if worker.is_cancelled:
                return None
            ok, msg = route_pro.delete_static_route(dest, mask)
            return ("Delete Route", ok, msg)

        w = Worker(_work)
        w.signals.result.connect(self._on_route_action_result)
        w.signals.error.connect(lambda err: self._on_route_action_error("Delete Route", err))
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_route_action_result(self, payload) -> None:
        if not widget_is_valid(self) or payload is None:
            return
        action, ok, msg = payload
        self._apply_route_action_result(action, ok, msg)

    def _on_route_action_error(self, action: str, message: str) -> None:
        if not widget_is_valid(self):
            return
        self._apply_route_action_result(action, False, message)

    # ── Lifecycle & Worker Cancellation ─────────────────────────────────────

    def cancel_all(self) -> None:
        """Cancel all in-flight background workers safely."""
        retire(self._workers)

    def done(self, result: int) -> None:
        self.cancel_all()
        super().done(result)

    def closeEvent(self, event) -> None:
        self.cancel_all()
        super().closeEvent(event)
