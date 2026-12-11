from __future__ import annotations

import os
import runpy
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch


class AutorunTests(unittest.TestCase):
    def test_gui_restores_interaction_before_starting_mcp(self) -> None:
        hooks = type("UI_Hooks", (), {"hook": Mock(), "unhook": Mock()})
        kernwin = SimpleNamespace(UI_Hooks=hooks, cvar=SimpleNamespace(batch=1))
        modules = {"ida_kernwin": kernwin, "ida_loader": SimpleNamespace(),
                   "ida_nalt": SimpleNamespace()}
        with (patch.dict("sys.modules", modules),
              patch.object(sys, "path", sys.path.copy()),
              patch.dict(os.environ, {"IDA_PRO_AGENT_HEADLESS": "0"}),
              patch("atexit.register")):
            namespace = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ida_pro_agent" / "autorun.py"))
        ready = namespace["_hooks"].ready_to_run
        start = Mock(side_effect=lambda: self.assertEqual(kernwin.cvar.batch, 0))
        with patch.dict(ready.__globals__, {"start_mcp_server": start}):
            ready()
        start.assert_called_once_with()
        hooks.hook.assert_called_once_with()
        hooks.unhook.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
