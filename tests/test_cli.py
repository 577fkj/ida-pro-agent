from __future__ import annotations

import contextlib
import io
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ida_pro_agent.cli import main


class CliTests(unittest.TestCase):
    def run_main(self, argv: list[str], token: str = "") -> tuple[Mock, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch.dict("os.environ", {"IDA_PRO_AGENT_TOKEN": token}),
            patch("ida_pro_agent.cli.IdaAgentConfig.from_inputs"),
            patch("ida_pro_agent.cli.load_settings", return_value=({"server": {"idb_dir": "idb"}}, Path.cwd())),
            patch("ida_pro_agent.cli.create_server") as factory,
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            self.assertEqual(main(argv), 0)
        return factory, stdout.getvalue(), stderr.getvalue()

    def test_stdio_does_not_write_startup_text(self) -> None:
        factory, stdout, stderr = self.run_main([])
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "")
        factory.return_value.run.assert_called_once_with("stdio")

    def test_http_reports_url_only_on_stderr(self) -> None:
        factory, stdout, stderr = self.run_main(["--transport", "streamable-http"])
        self.assertEqual(stdout, "")
        self.assertIn("http://127.0.0.1:8765/mcp", stderr)
        factory.return_value.run.assert_called_once_with("streamable-http")

    def test_server_allows_empty_token(self) -> None:
        factory, stdout, stderr = self.run_main(["--server"])
        self.assertIsNone(factory.call_args.kwargs["auth_token"])
        self.assertEqual(stdout, "")
        factory.return_value.run.assert_called_once_with("streamable-http")

    def test_config_values_and_relative_storage_are_forwarded(self) -> None:
        settings = {"server": {"idb_dir": "databases", "headless": False, "port": 9000},
                    "ida": {"install_dir": "configured-install"}}
        with (patch("ida_pro_agent.cli.load_settings", return_value=(settings, Path.cwd())) as loader,
              patch("ida_pro_agent.cli.IdaAgentConfig.from_inputs") as config,
              patch("ida_pro_agent.cli.create_server") as factory,
              patch.dict("os.environ", {"IDA_PRO_AGENT_TOKEN": ""}),
              contextlib.redirect_stderr(io.StringIO())):
            main(["--server", "--config", "custom.toml", "--port", "9001"])
        loader.assert_called_once_with("custom.toml", server_mode=True)
        self.assertEqual(config.call_args.kwargs["idb_dir"], Path.cwd() / "databases")
        self.assertFalse(config.call_args.kwargs["headless"])
        self.assertEqual(config.call_args.kwargs["ida_install_dir"], "configured-install")
        self.assertEqual(factory.call_args.kwargs["transport_port"], 9001)

    def test_server_uses_http_and_token(self) -> None:
        factory, stdout, stderr = self.run_main(["--server"], token="test-token")
        self.assertEqual(stdout, "")
        self.assertNotIn("test-token", stderr)
        self.assertEqual(factory.call_args.kwargs["transport_host"], "0.0.0.0")
        self.assertEqual(factory.call_args.kwargs["auth_token"], "test-token")
        factory.return_value.run.assert_called_once_with("streamable-http")

    def test_invalid_arguments_are_rejected(self) -> None:
        for argv in (
            ["--server", "--transport", "stdio"],
            ["--port", "0"],
            ["--default-ida-port", "65535", "--default-ida-port-span", "1"],
            ["--workspace-root", "C:\\work"],
        ):
            with self.subTest(argv=argv), patch.dict("os.environ", {"IDA_PRO_AGENT_TOKEN": ""}), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as exc:
                    main(argv)
                self.assertEqual(exc.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
