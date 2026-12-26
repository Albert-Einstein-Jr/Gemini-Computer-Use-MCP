r"""
Core regression test suite for Local Agent MCP Server.

Run with a synthetic token (never touches real `.env` / `.oauth_state.json`):
    $env:MCP_AUTH_TOKEN="test-synthetic-token-1234567890abcdef"
    .\.venv\Scripts\python.exe -m unittest discover -s tests -v
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import inspect
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import httpx

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Ensure unit tests never depend on reading a real secret
os.environ.setdefault("MCP_AUTH_TOKEN", "test-synthetic-token-1234567890abcdef")

import auth  # noqa: E402
import config  # noqa: E402
import server  # noqa: E402
import tools_cli  # noqa: E402
import tools_gui  # noqa: E402


class TestModuleAssemblyAndBOM(unittest.TestCase):
    def test_repo_files_no_utf8_bom(self) -> None:
        skip = {".env", ".oauth_state.json", "server.out.log", "server.err.log", "server.log"}
        for p in sorted(ROOT.iterdir()):
            if p.is_file() and p.name not in skip:
                raw = p.read_bytes()
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"Unexpected BOM in {p.name}")

    def test_all_17_mcp_tools_registered(self) -> None:
        expected = {
            "get_environment_info",
            "set_working_directory",
            "run_powershell",
            "start_background_process",
            "get_background_process_output",
            "stop_background_process",
            "list_background_processes",
            "list_directory",
            "read_file",
            "read_image",
            "write_file",
            "edit_file",
            "grep_search",
            "list_windows",
            "inspect_ui_tree",
            "ui_interact",
            "screenshot_fallback",
        }
        actual = {t.name for t in server.mcp._tool_manager.list_tools()}
        self.assertEqual(actual, expected)


class TestBOMAndFileTools(unittest.TestCase):
    def test_edit_file_preserves_bom_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            f_nobom = tdp / "nobom.py"
            f_nobom.write_bytes('x = "old"\n'.encode("utf-8"))
            res = tools_cli.edit_file(str(f_nobom), "old", "new")
            self.assertIn("Successfully replaced", res)
            self.assertFalse(f_nobom.read_bytes().startswith(b"\xef\xbb\xbf"))
            self.assertEqual(f_nobom.read_bytes(), b'x = "new"\n')

            f_bom = tdp / "bom.txt"
            f_bom.write_bytes(b"\xef\xbb\xbf" + "a\nb\n".encode("utf-8"))
            res2 = tools_cli.edit_file(str(f_bom), "b", "c")
            self.assertIn("Successfully replaced", res2)
            self.assertTrue(f_bom.read_bytes().startswith(b"\xef\xbb\xbf"))
            self.assertEqual(f_bom.read_bytes().decode("utf-8-sig"), "a\nc\n")

    def test_sensitive_files_blocked(self) -> None:
        for sf in (".env", ".oauth_state.json", "server.out.log", "server.err.log", "server.log"):
            self.assertIn("Access denied", tools_cli.read_file(sf))
            self.assertIn("Access denied", tools_cli.edit_file(sf, "a", "b"))
            self.assertIn("Access denied", tools_cli.write_file(sf, "x"))

        listing = tools_cli.list_directory(".")
        for sf in (".env", ".oauth_state.json", "server.out.log", "server.err.log", "server.log"):
            self.assertNotIn(f"[FILE] {sf} ", listing)

        grep_out = tools_cli.grep_search("MCP_AUTH_TOKEN", ".")
        for sf in (".env:", ".oauth_state.json:", "server.out.log:", "server.err.log:", "server.log:"):
            self.assertNotIn(sf, grep_out)

    def test_read_write_grep_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            big = tdp / "big.txt"
            big.write_bytes(b"a" * (config.MAX_READ_FILE_BYTES + 16))
            self.assertIn("too large", tools_cli.read_file(str(big)).lower())

            bin_f = tdp / "bin.dat"
            bin_f.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00IHDR")
            self.assertIn("binary file", tools_cli.read_file(str(bin_f)).lower())

            small = tdp / "small.txt"
            small.write_text("l1\nl2\n", encoding="utf-8")
            oor = tools_cli.read_file(str(small), start_line=99)
            self.assertIn("has only 2 lines", oor)
            self.assertIn("out of range", oor)

            self.assertIn("is a directory", tools_cli.write_file(str(tdp), "x").lower())

            gb = tdp / "gb.txt"
            gb.write_bytes("第一行\n本地代理测试\n".encode("gb18030"))
            found = tools_cli.grep_search("本地代理测试", path=str(tdp))
            self.assertIn("gb.txt:2:", found)


class TestPowerShellAndBackgroundManager(unittest.TestCase):
    def test_dangerous_and_obfuscated_commands_blocked(self) -> None:
        blocked = [
            "powershell -EncodedCommand SQBFAFgA",
            "powershell -ec SQBFAFgA",
            'i`e`x "echo 1"',
            r"Remove-Item -Recurse -Force C:\Windows\Temp",
            f"Get-Content {ROOT / '.env'}",
            "Get-Content .env",
            "Get-Content .oauth_state.json",
            "vssadmin delete shadows /all",
            "bcdedit /set test",
        ]
        for cmd in blocked:
            self.assertTrue(
                tools_cli.run_powershell(cmd).startswith("Blocked by safety policy:"),
                f"Expected block for: {cmd}",
            )
            self.assertTrue(
                tools_cli.start_background_process(cmd).startswith("Blocked by safety policy:"),
                f"Expected background block for: {cmd}",
            )

    def test_powershell_disabled_mode(self) -> None:
        old = config.STATE.powershell_mode
        try:
            config.STATE.powershell_mode = "disabled"
            self.assertIn("disabled", tools_cli.run_powershell("Write-Output 1").lower())
            self.assertIn("disabled", tools_cli.start_background_process("Write-Output 1").lower())
        finally:
            config.STATE.powershell_mode = old

    def test_background_process_lifecycle_and_port_release(self) -> None:
        py_exe = str(ROOT / ".venv/Scripts/python.exe")
        port = 18778
        cmd = (
            f'& "{py_exe}" -u -c "import http.server, socketserver; '
            f"print('UNIT_BG_READY', flush=True); "
            f"socketserver.TCPServer(('127.0.0.1', {port}), http.server.SimpleHTTPRequestHandler).serve_forever()\""
        )
        start_out = tools_cli.start_background_process(cmd, label="unit-bg-http")
        m = re.search(r"job_id\s*:\s*(bg-[0-9a-f]+)", start_out)
        self.assertIsNotNone(m, start_out)
        assert m is not None
        job_id = m.group(1)

        try:
            ready = False
            for _ in range(40):
                try:
                    if httpx.get(f"http://127.0.0.1:{port}/README.md", timeout=1).status_code == 200:
                        ready = True
                        break
                except Exception:
                    time.sleep(0.2)
            self.assertTrue(ready, tools_cli.get_background_process_output(job_id))
            out = tools_cli.get_background_process_output(job_id)
            self.assertIn("status    : running", out)
            self.assertIn("UNIT_BG_READY", out)
            self.assertIn(job_id, tools_cli.list_background_processes())
        finally:
            stop_out = tools_cli.stop_background_process(job_id)

        self.assertIn("Stopped background job", stop_out)
        time.sleep(0.3)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", port))


class TestOAuthSecurityAndConcurrency(unittest.TestCase):
    def test_redirect_whitelist_and_dcr_cap(self) -> None:
        from mcp.server.auth.provider import RegistrationError
        from mcp.shared.auth import InvalidRedirectUriError, OAuthClientInformationFull
        from pydantic import AnyUrl

        with tempfile.TemporaryDirectory() as td:
            prov = auth.LocalOAuthProvider("synth-secret-1234", Path(td) / "oauth.json")

            async def _run() -> None:
                self.assertIsNone(await prov.get_client("gemini-public"))
                gw = await prov.get_client("gemini-web")
                self.assertIsNotNone(gw)
                assert gw is not None
                gw.validate_redirect_uri(AnyUrl("https://gemini.google.com/cb"))
                gw.validate_redirect_uri(AnyUrl("https://oauth-redirect.googleusercontent.com/r/abc"))
                with self.assertRaises(InvalidRedirectUriError):
                    gw.validate_redirect_uri(AnyUrl("https://evil.example.com/cb"))

                bad = OAuthClientInformationFull(
                    client_id="bad-1",
                    redirect_uris=[AnyUrl("https://evil.example.com/cb")],
                )
                with self.assertRaises(RegistrationError):
                    await prov.register_client(bad)

                for i in range(auth.MAX_OAUTH_CLIENTS + 2):
                    c = OAuthClientInformationFull(
                        client_id=f"c-{i}",
                        client_id_issued_at=1000 + i,
                        redirect_uris=[AnyUrl("https://oauth-redirect.googleusercontent.com/r/x")],
                    )
                    await prov.register_client(c)
                self.assertLessEqual(len(prov.clients), auth.MAX_OAUTH_CLIENTS)

            asyncio.run(_run())

    def test_concurrent_atomic_save_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            sf = tdp / ".oauth_state.json"
            prov = auth.LocalOAuthProvider("synth-secret", sf)

            def _worker(i: int) -> None:
                with prov._state_lock:
                    prov.clients[f"c-{i}"] = {"client_id": f"c-{i}"}
                prov._save_state()

            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
                for f in [ex.submit(_worker, i) for i in range(50)]:
                    f.result()

            data = json.loads(sf.read_text(encoding="utf-8"))
            self.assertEqual(len(data["clients"]), 50)
            self.assertEqual(list(tdp.glob("*.tmp.*")), [])


class TestGUISafetyAndPrimitives(unittest.TestCase):
    def test_env_info_has_is_admin(self) -> None:
        info = json.loads(tools_cli.get_environment_info())
        self.assertIn("is_admin", info)
        self.assertIsInstance(info["is_admin"], bool)

    def test_bring_hwnd_no_alt_key(self) -> None:
        src = inspect.getsource(tools_gui._bring_hwnd_to_front)
        self.assertNotIn('keyDown("alt")', src)
        self.assertIn("AttachThreadInput", src)

    def test_zero_rect_control_refuses_click(self) -> None:
        fake_ctrl = MagicMock()
        fake_ctrl.Name = "HiddenBtn"
        fake_ctrl.ControlTypeName = "ButtonControl"
        fake_ctrl.BoundingRectangle = SimpleNamespace(left=0, top=0, right=0, bottom=0)
        fake_ctrl.GetPattern.return_value = None

        with (
            patch.object(tools_gui, "_resolve_candidate_windows", return_value=[(1234, "Fake")]),
            patch.object(tools_gui, "_bring_hwnd_to_front", return_value=True),
            patch.object(tools_gui, "_uipi_diagnostic", return_value=""),
            patch.object(tools_gui.auto, "ControlFromHandle", return_value=MagicMock()),
            patch.object(tools_gui, "_find_matching_controls", return_value=[fake_ctrl]),
            patch.object(tools_gui.pyautogui, "click") as mock_click,
        ):
            res = tools_gui.ui_interact(action="click_control", window_title="Fake", control_name="HiddenBtn")
            self.assertIn("Refused to click (0, 0)", res)
            mock_click.assert_not_called()

    def test_uipi_warning_on_elevated_target(self) -> None:
        with (
            patch.object(tools_gui, "_is_current_process_admin", return_value=False),
            patch.object(tools_gui, "_is_hwnd_elevated", return_value=True),
            patch.object(tools_gui, "_resolve_target_hwnd", return_value=(4321, "AdminTerm")),
            patch.object(tools_gui, "_bring_hwnd_to_front", return_value=False),
        ):
            res = tools_gui.ui_interact(action="activate_window", window_title="AdminTerm")
            self.assertIn("[UIPI Warning]", res)

    def test_hover_drag_wait_for_control(self) -> None:
        with (
            patch.object(tools_gui.pyautogui, "moveTo") as mock_move,
            patch.object(tools_gui.pyautogui, "click") as mock_click,
            patch.object(tools_gui.pyautogui, "dragTo") as mock_drag,
        ):
            r_h = tools_gui.ui_interact(action="hover", x=200, y=300, duration=0.1)
            self.assertIn("Hovered at physical coordinates (200, 300)", r_h)
            mock_move.assert_called_with(200, 300, duration=0.1)
            mock_click.assert_not_called()

            r_d = tools_gui.ui_interact(action="drag", x=10, y=20, to_x=110, to_y=120, duration=0.2)
            self.assertIn("Dragged (left, 0.20s)", r_d)
            mock_drag.assert_called_with(110, 120, duration=0.2, button="left")

        fake_ctrl = MagicMock()
        fake_ctrl.Name = "Loaded"
        fake_ctrl.ControlTypeName = "ButtonControl"
        fake_ctrl.AutomationId = "idLoaded"
        fake_ctrl.BoundingRectangle = SimpleNamespace(left=10, top=20, right=110, bottom=60)
        calls = {"n": 0}

        def _find(*_args: object, **_kwargs: object) -> list[MagicMock]:
            calls["n"] += 1
            self.assertFalse(config.GUI_LOCK.locked())
            return [fake_ctrl] if calls["n"] >= 2 else []

        with (
            patch.object(tools_gui, "_resolve_candidate_windows", return_value=[(8888, "App")]),
            patch.object(tools_gui.auto, "ControlFromHandle", return_value=MagicMock()),
            patch.object(tools_gui, "_find_matching_controls", side_effect=_find),
        ):
            r_w = tools_gui.ui_interact(
                action="wait_for_control",
                window_title="App",
                control_name="Loaded",
                timeout_seconds=2.0,
                poll_interval=0.1,
            )
            self.assertIn("Found control [ButtonControl]", r_w)

    def test_uwp_window_priority_prefers_application_frame(self) -> None:
        fake_windows = [
            {
                "hwnd": 4263070,
                "title": "设置",
                "class_name": "Windows.UI.Core.CoreWindow",
                "pid": 13352,
                "rect": (0, 1, 1684, 1007),
                "width": 1684,
                "height": 1006,
                "active": False,
            },
            {
                "hwnd": 5507482,
                "title": "设置",
                "class_name": "ApplicationFrameWindow",
                "pid": 23608,
                "rect": (1, 1, 1707, 1019),
                "width": 1706,
                "height": 1018,
                "active": False,
            },
        ]
        with (
            patch.object(tools_gui, "_enum_visible_windows", return_value=fake_windows),
            patch.object(tools_gui, "_is_window_cloaked", return_value=False),
            patch.object(tools_gui.win32gui, "IsIconic", return_value=False),
        ):
            chosen_hwnd, chosen_title = tools_gui._resolve_target_hwnd("设置")
            self.assertEqual(chosen_hwnd, 5507482)
            self.assertEqual(chosen_title, "设置")
            candidates = tools_gui._resolve_candidate_windows("设置")
            self.assertEqual([h for h, _ in candidates], [5507482, 4263070])

    def test_comerror_fallback_to_next_candidate_window(self) -> None:
        from comtypes import COMError

        com_err = COMError(-2147024809, "参数错误。", (None, None, None, 0, None))
        root_ctrl = MagicMock()
        root_ctrl.ControlTypeName = "WindowControl"
        root_ctrl.Name = "设置"
        root_ctrl.AutomationId = ""
        root_ctrl.BoundingRectangle = SimpleNamespace(left=1, top=1, right=1707, bottom=1019)
        root_ctrl.GetFirstChildControl.return_value = None

        target_ctrl = MagicMock()
        target_ctrl.Name = "Bluetooth"
        target_ctrl.ControlTypeName = "ButtonControl"
        target_ctrl.AutomationId = "btnBluetooth"
        target_ctrl.BoundingRectangle = SimpleNamespace(left=100, top=200, right=260, bottom=240)
        target_ctrl.GetPattern.return_value = None

        def _ctrl_from_handle(h: int) -> MagicMock:
            if h == 4263070:
                raise com_err
            if h == 5507482:
                return root_ctrl
            raise AssertionError(f"Unexpected hwnd={h}")

        candidates = [(4263070, "设置"), (5507482, "设置")]
        with (
            patch.object(tools_gui, "_resolve_candidate_windows", return_value=candidates),
            patch.object(tools_gui, "_bring_hwnd_to_front", return_value=True),
            patch.object(tools_gui, "_uipi_diagnostic", return_value=""),
            patch.object(tools_gui.auto, "ControlFromHandle", side_effect=_ctrl_from_handle),
            patch.object(tools_gui, "_find_matching_controls", return_value=[target_ctrl]),
            patch.object(tools_gui.pyautogui, "moveTo") as mock_move,
            patch.object(tools_gui.pyautogui, "click") as mock_click,
        ):
            tree_out = tools_gui.inspect_ui_tree(window_title="设置")
            self.assertIn("hwnd=5507482", tree_out)
            self.assertNotIn("Error:", tree_out)

            wait_out = tools_gui.ui_interact(
                action="wait_for_control",
                window_title="设置",
                control_name="Bluetooth",
                timeout_seconds=1.0,
                poll_interval=0.1,
            )
            self.assertIn("Found control [ButtonControl] Name='Bluetooth'", wait_out)
            self.assertIn("hwnd=5507482", wait_out)

            hover_out = tools_gui.ui_interact(
                action="hover",
                window_title="设置",
                control_name="Bluetooth",
                duration=0.05,
            )
            self.assertIn("Hovered over [ButtonControl] Name='Bluetooth'", hover_out)
            mock_move.assert_called()

            click_out = tools_gui.ui_interact(
                action="click_control",
                window_title="设置",
                control_name="Bluetooth",
            )
            self.assertIn("Clicked (left) [ButtonControl] Name='Bluetooth'", click_out)
            mock_click.assert_called_with(180, 220, button="left")

    def test_wait_for_control_transient_and_persistent_com_errors(self) -> None:
        from comtypes import COMError

        com_err = COMError(-2147024809, "参数错误。", (None, None, None, 0, None))
        target_ctrl = MagicMock()
        target_ctrl.Name = "Apply"
        target_ctrl.ControlTypeName = "ButtonControl"
        target_ctrl.AutomationId = "btnApply"
        target_ctrl.BoundingRectangle = SimpleNamespace(left=50, top=60, right=150, bottom=100)

        # 1) Transient COM errors on first 2 polls, then succeeds on 3rd poll
        attempts = {"n": 0}

        def _transient_ctrl(_h: int) -> MagicMock:
            attempts["n"] += 1
            if attempts["n"] <= 2:
                raise com_err
            return MagicMock()

        with (
            patch.object(tools_gui, "_resolve_candidate_windows", return_value=[(5507482, "设置")]),
            patch.object(tools_gui, "_uipi_diagnostic", return_value=""),
            patch.object(tools_gui.auto, "ControlFromHandle", side_effect=_transient_ctrl),
            patch.object(tools_gui, "_find_matching_controls", return_value=[target_ctrl]),
        ):
            ok_out = tools_gui.ui_interact(
                action="wait_for_control",
                window_title="设置",
                control_name="Apply",
                timeout_seconds=2.0,
                poll_interval=0.1,
            )
            self.assertIn("Found control [ButtonControl] Name='Apply'", ok_out)
            self.assertEqual(attempts["n"], 3)

        # 2) Persistent COM error until timeout -> clean timeout message with Last UIA error
        with (
            patch.object(tools_gui, "_resolve_candidate_windows", return_value=[(4263070, "设置")]),
            patch.object(tools_gui, "_uipi_diagnostic", return_value=""),
            patch.object(tools_gui.auto, "ControlFromHandle", side_effect=com_err),
        ):
            t0 = time.monotonic()
            to_out = tools_gui.ui_interact(
                action="wait_for_control",
                window_title="设置",
                control_name="Missing",
                timeout_seconds=0.5,
                poll_interval=0.1,
            )
            elapsed = time.monotonic() - t0
            self.assertIn("Timeout after 0.5s", to_out)
            self.assertIn("Last UIA error:", to_out)
            self.assertIn("COMError", to_out)
            self.assertGreaterEqual(elapsed, 0.4)

    def test_inspect_ui_tree_catches_com_error(self) -> None:
        from comtypes import COMError

        com_err = COMError(-2147024809, "参数错误。", (None, None, None, 0, None))
        with (
            patch.object(tools_gui, "_resolve_candidate_windows", return_value=[(4263070, "设置")]),
            patch.object(tools_gui, "_uipi_diagnostic", return_value=""),
            patch.object(tools_gui.auto, "ControlFromHandle", side_effect=com_err),
        ):
            res = tools_gui.inspect_ui_tree(window_title="设置")
            self.assertTrue(res.startswith("Error:"), res)
            self.assertIn("COMError", res)

    def test_read_image_modes_resize_and_security(self) -> None:
        import base64
        from PIL import Image as PILImage

        with tempfile.TemporaryDirectory() as td:
            img_path = Path(td) / "sample.png"
            PILImage.new("RGBA", (800, 400), (20, 120, 220, 180)).save(img_path, format="PNG")

            # 1) Default return_mode='resource' emits [TextContent, EmbeddedResource(Blob)] and resizes to 200
            out_default = tools_gui.read_image(str(img_path), max_dimension=200)
            self.assertEqual(len(out_default), 2)
            self.assertEqual(out_default[0].type, "text")
            self.assertIn("200x100 image/png", out_default[0].text)
            self.assertIn("mode=resource", out_default[0].text)
            self.assertEqual(out_default[1].type, "resource")
            self.assertEqual(out_default[1].resource.mime_type, "image/png")
            self.assertEqual(
                out_default[1].resource.model_dump(by_alias=True, exclude_none=True)["mimeType"],
                "image/png",
            )
            self.assertGreater(len(base64.b64decode(out_default[1].resource.blob)), 0)

            out_res_only = tools_gui.read_image(str(img_path), max_dimension=200, return_mode="resource_only")
            self.assertEqual(len(out_res_only), 1)
            self.assertEqual(out_res_only[0].type, "resource")

            # 2) return_mode='image' preserves standard MCP ImageContent compatibility
            out_img = tools_gui.read_image(str(img_path), max_dimension=200, return_mode="image")
            self.assertEqual(len(out_img), 2)
            self.assertEqual(out_img[1].type, "image")
            self.assertEqual(out_img[1].mime_type, "image/png")
            self.assertEqual(out_img[1].model_dump(by_alias=True, exclude_none=True)["mimeType"], "image/png")
            self.assertGreater(len(base64.b64decode(out_img[1].data)), 0)

            # 3) return_mode='image_only' + output_format='jpeg' flattens RGBA cleanly
            out_only = tools_gui.read_image(
                str(img_path), max_dimension=200, output_format="jpeg", return_mode="image_only"
            )
            self.assertEqual(len(out_only), 1)
            self.assertEqual(out_only[0].type, "image")
            self.assertEqual(out_only[0].mime_type, "image/jpeg")

            # 4) return_mode='data_uri' returns pure TextContent with data URI
            out_uri = tools_gui.read_image(str(img_path), max_dimension=100, return_mode="data_uri")
            self.assertEqual(len(out_uri), 1)
            self.assertEqual(out_uri[0].type, "text")
            self.assertIn("data:image/png;base64,", out_uri[0].text)

            # 5) read_file on PNG guides to read_image
            rf_out = tools_cli.read_file(str(img_path))
            self.assertIn("binary file", rf_out)
            self.assertIn("read_image", rf_out)

            # 6) Sensitive server file & invalid image are cleanly rejected
            env_out = tools_gui.read_image(str(ROOT / ".env"))
            self.assertIn("Error:", env_out[0].text)
            bad_path = Path(td) / "not_an_image.png"
            bad_path.write_bytes(b"not valid image bytes")
            bad_out = tools_gui.read_image(str(bad_path))
            self.assertIn("not a valid or supported image file", bad_out[0].text)

    def test_screenshot_fallback_return_modes(self) -> None:
        import base64

        class FakeShot:
            size = (16, 8)
            bgra = bytes([10, 20, 30, 255] * (16 * 8))

        class FakeMSS:
            monitors = [
                {"left": 0, "top": 0, "width": 16, "height": 8},
                {"left": 0, "top": 0, "width": 16, "height": 8},
            ]

            def __enter__(self) -> "FakeMSS":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def grab(self, region: dict[str, int]) -> FakeShot:
                return FakeShot()

        with tempfile.TemporaryDirectory() as td:
            with (
                patch.object(tools_gui, "SCREENSHOT_DIR", Path(td)),
                patch.object(tools_gui.mss, "MSS", FakeMSS),
            ):
                # Default return_mode='resource'
                out_def = tools_gui.screenshot_fallback()
                self.assertEqual(len(out_def), 2)
                self.assertEqual(out_def[0].type, "text")
                self.assertIn("mode=resource", out_def[0].text)
                self.assertEqual(out_def[1].type, "resource")
                self.assertEqual(out_def[1].resource.mime_type, "image/jpeg")
                self.assertTrue(out_def[1].resource.uri.startswith("file:///"))
                self.assertGreater(len(base64.b64decode(out_def[1].resource.blob)), 0)

                # resource_only
                out_ro = tools_gui.screenshot_fallback(return_mode="resource_only")
                self.assertEqual(len(out_ro), 1)
                self.assertEqual(out_ro[0].type, "resource")

                # image / image_only / data_uri
                out_img = tools_gui.screenshot_fallback(return_mode="image")
                self.assertEqual(len(out_img), 2)
                self.assertEqual(out_img[1].type, "image")
                self.assertEqual(out_img[1].mime_type, "image/jpeg")

                out_io = tools_gui.screenshot_fallback(return_mode="image_only")
                self.assertEqual(len(out_io), 1)
                self.assertEqual(out_io[0].type, "image")

                out_uri = tools_gui.screenshot_fallback(return_mode="data_uri")
                self.assertEqual(len(out_uri), 1)
                self.assertIn("data:image/jpeg;base64,", out_uri[0].text)

                # invalid return_mode
                out_bad = tools_gui.screenshot_fallback(return_mode="bogus")
                self.assertEqual(len(out_bad), 1)
                self.assertIn("Unsupported return_mode", out_bad[0].text)


class TestLiveServerSmoke(unittest.TestCase):
    def test_http_health_redaction_413_and_clean_exit(self) -> None:
        synth = "test-synthetic-token-1234567890abcdef"
        env = os.environ.copy()
        env["MCP_AUTH_TOKEN"] = synth
        env["MCP_ENDPOINT_PATH"] = "/mcp2"
        env["MCP_ALLOW_URL_TOKEN"] = "false"

        py_exe = str(ROOT / ".venv/Scripts/python.exe")
        proc = subprocess.Popen(
            [py_exe, "-u", str(ROOT / "server.py"), "--port", "18766"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        base = "http://127.0.0.1:18766"
        try:
            for _ in range(30):
                try:
                    if httpx.get(f"{base}/health", timeout=1).status_code == 200:
                        break
                except Exception:
                    time.sleep(0.2)
            else:
                self.fail("Server did not start on temp port 18766")

            c = httpx.Client(timeout=5)
            r_url = c.head(f"{base}/{synth}/mcp2")
            self.assertIn(r_url.status_code, (401, 404))

            r413 = c.post(
                f"{base}/mcp2",
                headers={"Authorization": f"Bearer {synth}", "Content-Type": "application/json"},
                content=b"z" * (2 * 1024 * 1024 + 64),
            )
            self.assertEqual(r413.status_code, 413)
        finally:
            proc.send_signal(signal.CTRL_BREAK_EVENT)
            rc = proc.wait(timeout=6)
            assert proc.stdout is not None and proc.stderr is not None
            out = proc.stdout.read()
            err = proc.stderr.read()

        self.assertEqual(rc, 0)
        self.assertNotIn(synth, out)
        self.assertIn("test****cdef", out)
        self.assertNotIn(synth, err)
        self.assertIn("[REDACTED]", err)


if __name__ == "__main__":
    unittest.main()
