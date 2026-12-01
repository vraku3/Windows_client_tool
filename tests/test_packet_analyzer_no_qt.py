"""Verify zero PyQt6 imports in Packet Analyzer's Qt-free engine packages."""
from __future__ import annotations

import ast
import pathlib

SRC_PA = pathlib.Path(__file__).resolve().parent.parent / "src" / "modules" / "packet_analyzer"
QT_FREE_DIRS = ("store", "capture", "dissect", "filters", "analysis", "examples", "export")


def test_packet_analyzer_engine_has_zero_pyqt6_imports():
    offenders: list[str] = []
    for sub in QT_FREE_DIRS:
        folder = SRC_PA / sub
        assert folder.is_dir(), f"Missing expected engine directory: {folder}"
        for py in sorted(folder.rglob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith("PyQt6"):
                            offenders.append(f"{py.relative_to(SRC_PA)}:{node.lineno} import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    if node.module and node.module.startswith("PyQt6"):
                        offenders.append(f"{py.relative_to(SRC_PA)}:{node.lineno} from {node.module}")
    assert offenders == [], "Qt imports found in Qt-free engine:\n" + "\n".join(offenders)
