"""Each Driver Manager mixin imports on its own (2026-12-06: both raised
'cannot import name ... from partially initialized module' when imported
before driver_module, a circular import the import sweep found)."""
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"


@pytest.mark.parametrize("name", ["_dm_tools", "_dm_updates"])
def test_mixin_imports_first(name):
    code = (f"import sys; sys.path.insert(0, {str(SRC)!r}); "
            f"import modules.driver_manager.{name} as m; "
            "import modules.driver_manager.driver_module as d; "
            "assert issubclass(d.DriverModule, (m._ToolsMixin if hasattr(m, '_ToolsMixin') else m._UpdatesMixin))")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          timeout=120, env={**__import__("os").environ, "QT_QPA_PLATFORM": "offscreen"})
    assert done.returncode == 0, done.stderr[-2000:]
