"""Stress Test sidebar owner: navigation never stops a running session."""
import logging

from PyQt6 import sip
from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.worker import Worker, retire
from core.long_op_pool import get_long_op_pool

from .engine.sensors import SensorAdapter
from .stress_tab import StressTab

logger = logging.getLogger(__name__)


def running_thermal_service():
    # Existing read-only accessor. Import kept above the Qt-free engine boundary.
    from modules.thermal_control.thermal_service import ThermalService
    service = ThermalService.instance
    return service if service is not None and not service._stopped else None


class StressModule(BaseModule):
    name = 'Stress Test'
    icon = '\u26a1'
    description = 'CPU and RAM stability testing with live sensors and automatic safety cutoff'
    group = ModuleGroup.TOOLS
    requires_admin = False

    def __init__(self):
        super().__init__()
        self._widget = None
        self._session = None
        self._stopped = False

    def create_widget(self):
        self._widget = StressTab(self)
        from ui.module_intro import add_module_intro
        add_module_intro(self._widget, "Loads the CPU and memory to check stability, with live "
                         "temperatures. A test stops by itself when a safety limit is reached; "
                         "save your work before starting one.")
        w = self._widget
        tips = (
            (w.cpu_mode, "Load every chosen CPU thread to 100%."),
            (w.ram_mode, "Fill and verify the chosen amount of memory, to find unstable RAM."),
            (w.threads, "How many CPU threads to load."),
            (w.ram_size, "How much memory the RAM test fills and checks."),
            (w.duration, "How long the test runs before it stops by itself."),
            (w.cpu_limit, "Stop the test at once if the CPU reaches this temperature."),
            (w.gpu_limit, "Stop the test at once if the GPU edge reaches this temperature."),
            (w.hotspot_limit, "Stop the test at once if the GPU hotspot reaches this temperature."),
            (w.ack, "Needed only when no CPU temperature can be read: the test then has no "
                    "temperature cut-off and is limited to 10 minutes."),
            (w.start_button, "Start the stress test with the settings above."),
            (w.stop_button, "Stop the test now."),
            (w.sensor_button, "Read the temperature and power sensors again."),
        )
        for widget, tip in tips:
            widget.setToolTip(tip)
        from ui.help import pane_help
        pane_help.apply(w, headers={
            "Sensor": "Temperature or power reading.",
            "Value / availability": "Current reading, or why it cannot be read.",
            "Min": "Lowest reading during this test.",
            "Max": "Highest reading during this test.",
            "Cut-off": "Reading at which the test stops by itself.",
        })
        return self._widget

    def make_sensors(self):
        return SensorAdapter(running_thermal_service)

    def start_session(self, session):
        if self._stopped or self._workers or (self._session and self._session.running):
            raise RuntimeError('A stress test is already running or the application is stopping')
        if self._session and self._session._sampler and self._session._sampler.is_alive():
            raise RuntimeError('The previous sensor read is still returning; restart is unavailable until it finishes')
        self._session = session
        worker = Worker(lambda _w: session.run())
        self._workers.append(worker)
        worker.signals.finished.connect(self._worker_done)
        get_long_op_pool().start(worker)

    def _worker_done(self):
        retire(self._workers)
        if self._widget is not None and not sip.isdeleted(self._widget):
            self._widget.poll()

    def on_activate(self):
        if self._widget is not None and not sip.isdeleted(self._widget):
            self._widget.activate()

    def on_deactivate(self):
        # Owned by the module: load and safety continue across navigation.
        if self._widget is not None and not sip.isdeleted(self._widget):
            self._widget.poll()
            if self._session is None or not self._session.running:
                self._widget.pause_idle()

    def on_stop(self):
        self._stopped = True
        if self._session:
            self._session.stop()
            if self._session.running:
                self._session.done.wait()  # Sensor reads never block session shutdown.
        retire(self._workers)
        if self._widget is not None and not sip.isdeleted(self._widget):
            self._widget.shutdown()
        super().on_stop()
