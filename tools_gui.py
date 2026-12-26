"""
Tier 2 (Zero-Vision Windows UI Automation + UIPI Diagnostics) &
Tier 3 (Visual Screenshot Fallback) tools for Local Agent MCP Server.
"""

from __future__ import annotations

import base64
import ctypes
import io
import sys
import time
from typing import Any

import mss
import pyautogui
import pyperclip
import uiautomation as auto
import win32clipboard
import win32con
import win32gui
import win32process
from mcp.server.mcpserver import MCPServer
from mcp.types import BlobResourceContents, EmbeddedResource, ImageContent, TextContent
from PIL import Image as PILImage
from PIL import ImageOps, UnidentifiedImageError

from config import (
    CaptureViewport,
    GUI_LOCK,
    SCREENSHOT_DIR,
    STATE,
    STATE_LOCK,
    _is_current_process_admin,
    format_size,
    logger,
    resolve_safe_path,
)

MAX_IMAGE_FILE_BYTES = 20 * 1024 * 1024  # 20 MB raw image safety cap


# ---------------------------------------------------------------------------
# Window Enumeration, Focus & Windows UIPI Helpers
# ---------------------------------------------------------------------------
def _enum_visible_windows(filter_title: str = "") -> list[dict[str, Any]]:
    fg_hwnd = win32gui.GetForegroundWindow()
    needle = filter_title.strip().lower()
    results: list[dict[str, Any]] = []

    def _callback(hwnd: int, _: Any) -> bool:
        if not win32gui.IsWindowVisible(hwnd):
            return True
        title = win32gui.GetWindowText(hwnd).strip()
        if not title:
            return True
        if needle and needle not in title.lower():
            return True
        try:
            rect = win32gui.GetWindowRect(hwnd)
            w = rect[2] - rect[0]
            h = rect[3] - rect[1]
            if w <= 0 or h <= 0:
                return True
            cls_name = win32gui.GetClassName(hwnd)
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
            results.append(
                {
                    "hwnd": hwnd,
                    "title": title,
                    "class_name": cls_name,
                    "pid": pid,
                    "rect": rect,
                    "width": w,
                    "height": h,
                    "active": hwnd == fg_hwnd,
                }
            )
        except Exception:
            pass
        return True

    win32gui.EnumWindows(_callback, None)
    return results


def _is_window_cloaked(hwnd: int) -> bool:
    if sys.platform != "win32" or not hwnd:
        return False
    try:
        DWMWA_CLOAKED = 14
        cloaked = ctypes.c_int(0)
        dwmapi = ctypes.WinDLL("dwmapi")
        hr = dwmapi.DwmGetWindowAttribute(
            ctypes.c_void_p(hwnd),
            ctypes.c_uint(DWMWA_CLOAKED),
            ctypes.byref(cloaked),
            ctypes.sizeof(cloaked),
        )
        return hr == 0 and cloaked.value != 0
    except Exception:
        return False


def _is_window_minimized_or_offscreen(hwnd: int, rect: tuple[int, int, int, int]) -> bool:
    try:
        if win32gui.IsIconic(hwnd):
            return True
    except Exception:
        pass
    l, t, _, _ = rect
    return l <= -30000 and t <= -30000


def _resolve_candidate_windows(window_title: str = "", hwnd: int = 0) -> list[tuple[int, str]]:
    if hwnd > 0 and win32gui.IsWindow(hwnd):
        return [(hwnd, win32gui.GetWindowText(hwnd))]
    if window_title.strip():
        matches = _enum_visible_windows(window_title)
        if not matches:
            raise ValueError(
                f"No visible window matching title '{window_title}'. Call `list_windows` first."
            )
        needle = window_title.strip().lower()

        def _rank(m: dict[str, Any]) -> tuple[int, int, int, int, int]:
            cand_hwnd = int(m["hwnd"])
            cand_title = str(m.get("title", ""))
            cand_rect = m.get("rect", (0, 0, 0, 0))
            cand_cls = str(m.get("class_name", ""))
            return (
                0 if cand_title.lower() == needle else 1,
                1 if _is_window_cloaked(cand_hwnd) else 0,
                0 if m.get("active", False) else 1,
                1 if _is_window_minimized_or_offscreen(cand_hwnd, cand_rect) else 0,
                1 if cand_cls == "Windows.UI.Core.CoreWindow" else 0,
            )

        ranked = sorted(matches, key=_rank)
        seen: set[int] = set()
        candidates: list[tuple[int, str]] = []
        for m in ranked:
            h = int(m["hwnd"])
            if h not in seen:
                seen.add(h)
                candidates.append((h, str(m.get("title", ""))))
        return candidates
    fg = win32gui.GetForegroundWindow()
    if not fg:
        raise ValueError("No active foreground window found.")
    return [(fg, win32gui.GetWindowText(fg))]


def _resolve_target_hwnd(window_title: str = "", hwnd: int = 0) -> tuple[int, str]:
    return _resolve_candidate_windows(window_title, hwnd)[0]


def _attach_uia_control(
    candidates: list[tuple[int, str]],
) -> tuple[auto.Control | None, int, str, str]:
    """
    Safely attach UIAutomation root control from an ordered list of candidate `(hwnd, title)`.
    Must be called inside `with auto.UIAutomationInitializerInThread():`.
    Catches COMError/OSError on each candidate and automatically falls back to the next.
    """
    if not candidates:
        return None, 0, "", "No candidate window handles provided."
    primary_hwnd, primary_title = candidates[0]
    last_err = ""
    for cand_hwnd, cand_title in candidates:
        try:
            ctrl = auto.ControlFromHandle(cand_hwnd)
            if ctrl:
                return ctrl, cand_hwnd, cand_title, ""
            last_err = f"ControlFromHandle({cand_hwnd}) returned None"
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            logger.debug(
                "ControlFromHandle failed for hwnd=%s ('%s'): %s",
                cand_hwnd,
                cand_title,
                last_err,
            )
    return None, primary_hwnd, primary_title, last_err


def _is_hwnd_elevated(hwnd: int) -> bool | None:
    if sys.platform != "win32" or not hwnd:
        return None
    try:
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        if not pid:
            return None
    except Exception:
        return None

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    TOKEN_QUERY = 0x0008
    TOKEN_ELEVATION = 20
    ERROR_ACCESS_DENIED = 5

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    advapi32.OpenProcessToken.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetTokenInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]

    h_proc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h_proc:
        err = ctypes.get_last_error()
        if err == ERROR_ACCESS_DENIED and not _is_current_process_admin():
            return True
        return None

    h_tok = ctypes.c_void_p()
    try:
        if not advapi32.OpenProcessToken(h_proc, TOKEN_QUERY, ctypes.byref(h_tok)):
            err = ctypes.get_last_error()
            if err == ERROR_ACCESS_DENIED and not _is_current_process_admin():
                return True
            return None
        elevation = ctypes.c_uint32(0)
        ret_len = ctypes.c_uint32(0)
        ok = advapi32.GetTokenInformation(
            h_tok,
            TOKEN_ELEVATION,
            ctypes.byref(elevation),
            ctypes.sizeof(elevation),
            ctypes.byref(ret_len),
        )
        if not ok:
            return None
        return bool(elevation.value)
    except Exception:
        return None
    finally:
        if h_tok.value:
            kernel32.CloseHandle(h_tok)
        kernel32.CloseHandle(h_proc)


def _uipi_diagnostic(hwnd: int, title: str, brought_to_front: bool | None = None) -> str:
    if _is_current_process_admin():
        return ""
    elevated = _is_hwnd_elevated(hwnd)
    if elevated is True:
        return (
            f"\n[UIPI Warning] Target window '{title}' (hwnd={hwnd}) appears to run with Administrator/"
            "elevated privileges while this MCP Server runs as a standard user. Windows UIPI blocks "
            "foreground focus changes, mouse/keyboard injection, and some UIAutomation interactions "
            "against elevated windows. Ask the user to perform this step manually (or only elevate "
            "the server temporarily when strictly required)."
        )
    if brought_to_front is False:
        cur_fg = win32gui.GetForegroundWindow()
        return (
            f"\n[UIPI/Focus Warning] Failed to bring window '{title}' (hwnd={hwnd}) to foreground "
            f"(active foreground hwnd={cur_fg}). The target window may be elevated (UIPI) or blocked "
            "by a modal/UAC desktop."
        )
    return ""


def _wait_window_restored(hwnd: int, max_wait: float = 0.6, poll: float = 0.05) -> None:
    deadline = time.monotonic() + max_wait
    while time.monotonic() < deadline:
        try:
            if not win32gui.IsIconic(hwnd):
                l, t, r, b = win32gui.GetWindowRect(hwnd)
                if (r - l) > 10 and (b - t) > 10:
                    return
        except Exception:
            return
        time.sleep(poll)


def _bring_hwnd_to_front(hwnd: int) -> bool:
    try:
        if win32gui.IsIconic(hwnd):
            win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
            _wait_window_restored(hwnd, max_wait=0.6, poll=0.05)

        if win32gui.GetForegroundWindow() == hwnd:
            return True

        try:
            win32gui.SetForegroundWindow(hwnd)
        except Exception:
            pass
        if win32gui.GetForegroundWindow() == hwnd:
            time.sleep(0.06)
            return True

        # Fallback without sending bare Alt key (which activates menu bars in VS Code/Chrome):
        # temporarily attach current thread input to the foreground and target threads.
        user32 = ctypes.windll.user32
        cur_tid = ctypes.windll.kernel32.GetCurrentThreadId()
        fg_hwnd = win32gui.GetForegroundWindow()
        fg_tid = win32process.GetWindowThreadProcessId(fg_hwnd)[0] if fg_hwnd else 0
        target_tid = win32process.GetWindowThreadProcessId(hwnd)[0]

        attached_fg = False
        attached_target = False
        try:
            if fg_tid and fg_tid != cur_tid:
                attached_fg = bool(user32.AttachThreadInput(cur_tid, fg_tid, True))
            if target_tid and target_tid != cur_tid and target_tid != fg_tid:
                attached_target = bool(user32.AttachThreadInput(cur_tid, target_tid, True))
            try:
                win32gui.BringWindowToTop(hwnd)
                win32gui.SetForegroundWindow(hwnd)
            except Exception:
                pass
        finally:
            if attached_target:
                user32.AttachThreadInput(cur_tid, target_tid, False)
            if attached_fg:
                user32.AttachThreadInput(cur_tid, fg_tid, False)

        time.sleep(0.08)
        return win32gui.GetForegroundWindow() == hwnd
    except Exception:
        return False


INTERACTIVE_CONTROL_TYPES = {
    "ButtonControl",
    "EditControl",
    "ComboBoxControl",
    "CheckBoxControl",
    "RadioButtonControl",
    "MenuItemControl",
    "TabItemControl",
    "ListItemControl",
    "TreeItemControl",
    "HyperlinkControl",
    "SliderControl",
    "SplitButtonControl",
}


# ---------------------------------------------------------------------------
# Tier 2: UI Automation Tools
# ---------------------------------------------------------------------------
def list_windows(filter_title: str = "") -> str:
    wins = _enum_visible_windows(filter_title)
    if not wins:
        return "No matching visible windows found."
    lines = [f"Visible Windows ({len(wins)}):"]
    for w in wins:
        badge = "[ACTIVE] " if w["active"] else "         "
        l, t, r, b = w["rect"]
        lines.append(
            f"{badge}hwnd={w['hwnd']} | Title=\"{w['title']}\" | Class={w['class_name']} "
            f"| PID={w['pid']} | Rect=({l},{t},{r},{b}) [{w['width']}x{w['height']}]"
        )
    return "\n".join(lines)


def inspect_ui_tree(
    window_title: str = "",
    hwnd: int = 0,
    max_depth: int = 4,
    interactive_only: bool = False,
    max_nodes: int = 250,
) -> str:
    try:
        candidates = _resolve_candidate_windows(window_title, hwnd)
    except ValueError as exc:
        return f"Error: {exc}"

    max_depth = max(1, min(max_depth, 10))
    max_nodes = max(20, min(max_nodes, 800))

    target_hwnd, resolved_title = candidates[0]
    try:
        with auto.UIAutomationInitializerInThread():
            root_ctrl, target_hwnd, resolved_title, attach_err = _attach_uia_control(candidates)
            if not root_ctrl:
                uipi_note = _uipi_diagnostic(target_hwnd, resolved_title)
                err_detail = f" ({attach_err})" if attach_err else ""
                return (
                    f"Error: Could not attach UIAutomation to hwnd={target_hwnd} "
                    f"('{resolved_title}'){err_detail}.{uipi_note}"
                )

            lines: list[str] = []
            node_count = 0

            def _walk(ctrl: auto.Control, depth: int) -> None:
                nonlocal node_count
                if node_count >= max_nodes or depth > max_depth:
                    return

                ctype = ctrl.ControlTypeName or "Control"
                short_type = ctype.removesuffix("Control")
                name = (ctrl.Name or "").strip().replace("\n", " ").replace("\r", "")
                if len(name) > 80:
                    name = name[:77] + "..."
                aid = (ctrl.AutomationId or "").strip()

                rect_str = ""
                center_str = ""
                valid_rect = False
                try:
                    rect = ctrl.BoundingRectangle
                    w = rect.right - rect.left
                    h = rect.bottom - rect.top
                    if w > 0 and h > 0:
                        valid_rect = True
                        cx = rect.left + w // 2
                        cy = rect.top + h // 2
                        rect_str = f"Rect=({rect.left},{rect.top},{rect.right},{rect.bottom})"
                        center_str = f"Center=({cx},{cy})"
                except Exception:
                    pass

                val_str = ""
                if ctype in ("EditControl", "ComboBoxControl", "TextControl", "DocumentControl"):
                    try:
                        vp = ctrl.GetPattern(auto.PatternId.ValuePattern)
                        if isinstance(vp, auto.ValuePattern) and vp.Value:
                            v = str(vp.Value).strip().replace("\n", " ")
                            if len(v) > 60:
                                v = v[:57] + "..."
                            if v and v != name:
                                val_str = f' Value="{v}"'
                    except Exception:
                        pass

                should_show = depth == 0 or (
                    valid_rect
                    and (not interactive_only or ctype in INTERACTIVE_CONTROL_TYPES)
                    and (name or aid or ctype in INTERACTIVE_CONTROL_TYPES or depth <= 2)
                )

                if should_show:
                    indent = "  " * depth
                    meta_parts = [f"[{short_type}]"]
                    if name:
                        meta_parts.append(f'Name="{name}"')
                    if aid:
                        meta_parts.append(f'Id="{aid}"')
                    if val_str:
                        meta_parts.append(val_str.strip())
                    if center_str:
                        meta_parts.append(center_str)
                    if rect_str and depth == 0:
                        meta_parts.append(rect_str)
                    lines.append(indent + " ".join(meta_parts))
                    node_count += 1

                if depth < max_depth and node_count < max_nodes:
                    try:
                        child = ctrl.GetFirstChildControl()
                        while child and node_count < max_nodes:
                            _walk(child, depth + 1)
                            child = child.GetNextSiblingControl()
                    except Exception:
                        pass

            _walk(root_ctrl, 0)
    except Exception as exc:
        logger.warning("inspect_ui_tree failed for hwnd=%s ('%s'): %s", target_hwnd, resolved_title, exc)
        uipi_note = _uipi_diagnostic(target_hwnd, resolved_title)
        return (
            f"Error: UIAutomation failed for hwnd={target_hwnd} ('{resolved_title}'): "
            f"{type(exc).__name__}: {exc}{uipi_note}"
        )

    header = (
        f"UI Tree for Window: \"{resolved_title}\" (hwnd={target_hwnd}, "
        f"nodes={node_count}, max_depth={max_depth}, interactive_only={interactive_only})"
    )
    footer = ""
    if node_count >= max_nodes:
        footer = f"\n... [Truncated at {max_nodes} nodes; set interactive_only=True or narrow target]"
    elif node_count <= 2:
        footer = (
            "\n[Hint] Very few accessibility controls exposed (likely custom-drawn/Canvas/DirectX UI). "
            "If you cannot operate via keyboard shortcuts, you may use `screenshot_fallback`."
        )
    uipi_note = _uipi_diagnostic(target_hwnd, resolved_title)
    return header + "\n" + "\n".join(lines) + footer + uipi_note


def _find_matching_controls(
    root_ctrl: auto.Control,
    control_name: str = "",
    automation_id: str = "",
    control_type: str = "",
    max_depth: int = 7,
) -> list[auto.Control]:
    want_name = control_name.strip().lower()
    want_id = automation_id.strip().lower()
    want_type = control_type.strip().lower().removesuffix("control")

    exact_matches: list[auto.Control] = []
    partial_matches: list[auto.Control] = []

    def _search(ctrl: auto.Control, depth: int) -> None:
        if depth > max_depth or len(exact_matches) >= 20:
            return
        if depth > 0:
            ctype = (ctrl.ControlTypeName or "").lower().removesuffix("control")
            cname = (ctrl.Name or "").strip()
            cid = (ctrl.AutomationId or "").strip()

            type_ok = (not want_type) or (ctype == want_type)
            id_ok = (not want_id) or (cid.lower() == want_id)
            if type_ok and id_ok:
                if not want_name:
                    exact_matches.append(ctrl)
                elif cname.lower() == want_name:
                    exact_matches.append(ctrl)
                elif want_name in cname.lower():
                    partial_matches.append(ctrl)

        if depth < max_depth:
            try:
                child = ctrl.GetFirstChildControl()
                while child:
                    _search(child, depth + 1)
                    child = child.GetNextSiblingControl()
            except Exception:
                pass

    _search(root_ctrl, 0)
    return exact_matches + partial_matches


def _paste_unicode_text(text: str, clear_first: bool = True, press_enter: bool = False) -> None:
    old_clip: str | None = None
    try:
        old_clip = pyperclip.paste()
    except Exception:
        old_clip = None

    try:
        if clear_first:
            pyautogui.hotkey("ctrl", "a")
            time.sleep(0.05)
            pyautogui.press("backspace")
            time.sleep(0.05)
        pyperclip.copy(text)
        time.sleep(0.05)
        pyautogui.hotkey("ctrl", "v")
        time.sleep(0.12)
        if press_enter:
            pyautogui.press("enter")
    finally:
        if old_clip is not None:
            try:
                pyperclip.copy(old_clip)
            except Exception:
                pass


def ui_interact(
    action: str,
    window_title: str = "",
    hwnd: int = 0,
    control_name: str = "",
    automation_id: str = "",
    control_type: str = "",
    index: int = 0,
    text: str = "",
    clear_first: bool = True,
    press_enter: bool = False,
    hotkey: str = "",
    x: int | None = None,
    y: int | None = None,
    norm_x: float | None = None,
    norm_y: float | None = None,
    button: str = "left",
    scroll_steps: int = -5,
    to_x: int | None = None,
    to_y: int | None = None,
    to_norm_x: float | None = None,
    to_norm_y: float | None = None,
    duration: float = 0.35,
    timeout_seconds: float = 10.0,
    poll_interval: float = 0.4,
) -> str:
    act = action.strip().lower()

    def _do_mouse_click(px: int, py: int, btn: str) -> None:
        b = btn.strip().lower()
        if b == "double":
            pyautogui.doubleClick(px, py, button="left")
        elif b in ("left", "right", "middle"):
            pyautogui.click(px, py, button=b)
        else:
            raise ValueError(f"Unsupported mouse button '{btn}'. Use left, right, middle, or double.")

    def _norm_to_physical(nx: float, ny: float) -> tuple[int, int, str]:
        with STATE_LOCK:
            vp = STATE.last_viewport
        clamped_nx = max(0.0, min(1000.0, float(nx)))
        clamped_ny = max(0.0, min(1000.0, float(ny)))
        px = int(round(vp.left + (clamped_nx / 1000.0) * vp.width))
        py = int(round(vp.top + (clamped_ny / 1000.0) * vp.height))
        return px, py, vp.label

    def _resolve_control_center(
        candidates: list[tuple[int, str]],
        uipi_note: str,
    ) -> tuple[int, int, str, str] | str:
        primary_hwnd = candidates[0][0]
        with auto.UIAutomationInitializerInThread():
            root_ctrl, target_hwnd, title, attach_err = _attach_uia_control(candidates)
            if not root_ctrl:
                err_detail = f" ({attach_err})" if attach_err else ""
                return f"Error: Could not attach UIAutomation to '{title}' (hwnd={target_hwnd}){err_detail}.{uipi_note}"
            if target_hwnd != primary_hwnd:
                brought_fb = _bring_hwnd_to_front(target_hwnd)
                uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought_fb)
            matches = _find_matching_controls(
                root_ctrl,
                control_name=control_name,
                automation_id=automation_id,
                control_type=control_type,
            )
            if not matches:
                return (
                    f"Error: No matching control found in '{title}' "
                    f"(name='{control_name}', id='{automation_id}', type='{control_type}'). "
                    f"Call `inspect_ui_tree` to verify exact control names/types.{uipi_note}"
                )
            idx = max(0, min(index, len(matches) - 1))
            ctrl = matches[idx]
            cname = ctrl.Name or ""
            ctype = ctrl.ControlTypeName or ""
            rect = ctrl.BoundingRectangle
            w = rect.right - rect.left
            h = rect.bottom - rect.top
            cx = rect.left + w // 2
            cy = rect.top + h // 2
            if w <= 0 or h <= 0 or (cx == 0 and cy == 0):
                try:
                    sip = ctrl.GetPattern(auto.PatternId.ScrollItemPattern)
                    if isinstance(sip, auto.ScrollItemPattern):
                        sip.ScrollIntoView()
                        time.sleep(0.1)
                        rect = ctrl.BoundingRectangle
                        w = rect.right - rect.left
                        h = rect.bottom - rect.top
                        cx = rect.left + w // 2
                        cy = rect.top + h // 2
                except Exception:
                    pass
            if w <= 0 or h <= 0 or (cx == 0 and cy == 0):
                return (
                    f"Error: Control [{ctype}] Name='{cname}' in '{title}' is hidden, collapsed, or "
                    f"off-screen (rect=({rect.left},{rect.top},{rect.right},{rect.bottom}), center=({cx},{cy})). "
                    f"Refused to move/click (0, 0) to prevent triggering Fail-Safe.{uipi_note}"
                )
            return cx, cy, f"[{ctype}] Name='{cname}' (match {idx + 1}/{len(matches)} in '{title}')", uipi_note

    def _run_wait_for_control() -> str:
        has_selector = any(s.strip() for s in (control_name, automation_id, control_type))
        if not has_selector:
            return "Error: Specify at least one of `control_name`, `automation_id`, or `control_type` for action='wait_for_control'."
        timeout_clamped = max(0.5, min(float(timeout_seconds), 30.0))
        poll_clamped = max(0.1, min(float(poll_interval), 2.0))
        start_ts = time.monotonic()
        deadline = start_ts + timeout_clamped
        last_hwnd = 0
        last_title = window_title or "(foreground)"
        last_error = ""

        while True:
            try:
                candidates = _resolve_candidate_windows(window_title, hwnd)
                if candidates:
                    last_hwnd, last_title = candidates[0]
            except ValueError:
                candidates = []

            if candidates:
                try:
                    with auto.UIAutomationInitializerInThread():
                        root_ctrl, attached_hwnd, attached_title, attach_err = _attach_uia_control(candidates)
                        if attach_err:
                            last_error = attach_err
                        if root_ctrl:
                            last_hwnd, last_title = attached_hwnd, attached_title
                            matches = _find_matching_controls(
                                root_ctrl,
                                control_name=control_name,
                                automation_id=automation_id,
                                control_type=control_type,
                            )
                            if matches:
                                idx = max(0, min(index, len(matches) - 1))
                                ctrl = matches[idx]
                                cname = ctrl.Name or ""
                                ctype = ctrl.ControlTypeName or ""
                                cid = (ctrl.AutomationId or "").strip()
                                rect = ctrl.BoundingRectangle
                                w = rect.right - rect.left
                                h = rect.bottom - rect.top
                                cx = rect.left + w // 2
                                cy = rect.top + h // 2
                                elapsed = time.monotonic() - start_ts
                                return (
                                    f"Found control [{ctype}] Name='{cname}' Id='{cid}' "
                                    f"at Center=({cx}, {cy}) Rect=({rect.left},{rect.top},{rect.right},{rect.bottom}) "
                                    f"(match {idx + 1}/{len(matches)} in '{attached_title}', hwnd={attached_hwnd}) "
                                    f"after {elapsed:.2f}s."
                                )
                except Exception as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    logger.debug("Transient UIA error during wait_for_control poll: %s", last_error)

            now = time.monotonic()
            if now >= deadline:
                uipi_note = _uipi_diagnostic(last_hwnd, last_title) if last_hwnd else ""
                err_note = f"\nLast UIA error: {last_error}" if last_error else ""
                return (
                    f"Timeout after {timeout_clamped:.1f}s: control not found in '{last_title}' "
                    f"(name='{control_name}', id='{automation_id}', type='{control_type}').{err_note}{uipi_note}"
                )
            time.sleep(min(poll_clamped, max(0.05, deadline - now)))

    def _run_ui_interact() -> str:
        if act == "activate_window":
            target_hwnd, title = _resolve_target_hwnd(window_title, hwnd)
            brought = _bring_hwnd_to_front(target_hwnd)
            uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought)
            status_word = "Activated" if brought else "Attempted to activate"
            return f"{status_word} window '{title}' (hwnd={target_hwnd}).{uipi_note}"

        if act == "hotkey":
            uipi_note = ""
            if window_title.strip() or hwnd > 0:
                target_hwnd, title = _resolve_target_hwnd(window_title, hwnd)
                brought = _bring_hwnd_to_front(target_hwnd)
                uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought)
            else:
                fg = win32gui.GetForegroundWindow()
                if fg:
                    uipi_note = _uipi_diagnostic(fg, win32gui.GetWindowText(fg) or "(foreground)")
            if not hotkey.strip():
                return "Error: `hotkey` parameter is required for action='hotkey' (e.g. 'ctrl+c', 'enter')."
            keys = [k.strip().lower() for k in hotkey.split("+") if k.strip()]
            if len(keys) == 1:
                pyautogui.press(keys[0])
            else:
                pyautogui.hotkey(*keys)
            return f"Sent hotkey: {'+'.join(keys)}{uipi_note}"

        if act == "click_xy":
            if x is None or y is None:
                return "Error: `x` and `y` physical pixel coordinates are required for action='click_xy'."
            uipi_note = ""
            if window_title.strip() or hwnd > 0:
                target_hwnd, title = _resolve_target_hwnd(window_title, hwnd)
                brought = _bring_hwnd_to_front(target_hwnd)
                uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought)
            _do_mouse_click(x, y, button)
            return f"Clicked ({button}) at physical coordinates ({x}, {y}).{uipi_note}"

        if act == "click_norm":
            if norm_x is None or norm_y is None:
                return "Error: `norm_x` and `norm_y` (0~1000) are required for action='click_norm'."
            px, py, vp_label = _norm_to_physical(norm_x, norm_y)
            uipi_note = ""
            if window_title.strip() or hwnd > 0:
                target_hwnd, title = _resolve_target_hwnd(window_title, hwnd)
                brought = _bring_hwnd_to_front(target_hwnd)
                uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought)
            _do_mouse_click(px, py, button)
            return (
                f"Clicked ({button}) at normalized ({max(0.0, min(1000.0, float(norm_x))):.1f}, "
                f"{max(0.0, min(1000.0, float(norm_y))):.1f}) -> "
                f"physical ({px}, {py}) within viewport '{vp_label}'.{uipi_note}"
            )

        if act == "scroll":
            if x is not None and y is not None:
                pyautogui.moveTo(x, y)
            elif norm_x is not None and norm_y is not None:
                px, py, _ = _norm_to_physical(norm_x, norm_y)
                pyautogui.moveTo(px, py)
            pyautogui.scroll(scroll_steps * 120)
            return f"Scrolled mouse wheel ({scroll_steps} steps)."

        if act == "hover":
            move_dur = max(0.0, min(float(duration), 2.0))
            uipi_note = ""
            if x is not None and y is not None:
                if window_title.strip() or hwnd > 0:
                    target_hwnd, title = _resolve_target_hwnd(window_title, hwnd)
                    brought = _bring_hwnd_to_front(target_hwnd)
                    uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought)
                pyautogui.moveTo(x, y, duration=move_dur)
                return f"Hovered at physical coordinates ({x}, {y}).{uipi_note}"
            if norm_x is not None and norm_y is not None:
                px, py, vp_label = _norm_to_physical(norm_x, norm_y)
                if window_title.strip() or hwnd > 0:
                    target_hwnd, title = _resolve_target_hwnd(window_title, hwnd)
                    brought = _bring_hwnd_to_front(target_hwnd)
                    uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought)
                pyautogui.moveTo(px, py, duration=move_dur)
                return (
                    f"Hovered at normalized ({max(0.0, min(1000.0, float(norm_x))):.1f}, "
                    f"{max(0.0, min(1000.0, float(norm_y))):.1f}) -> physical ({px}, {py}) "
                    f"within viewport '{vp_label}'.{uipi_note}"
                )
            has_selector = any(s.strip() for s in (control_name, automation_id, control_type))
            if not has_selector:
                return (
                    "Error: For action='hover', specify (`x`, `y`), (`norm_x`, `norm_y`), "
                    "or a control selector (`control_name` / `automation_id` / `control_type`)."
                )
            candidates = _resolve_candidate_windows(window_title, hwnd)
            target_hwnd, title = candidates[0]
            brought = _bring_hwnd_to_front(target_hwnd)
            uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought)
            resolved = _resolve_control_center(candidates, uipi_note)
            if isinstance(resolved, str):
                return resolved
            cx, cy, desc, uipi_note = resolved
            pyautogui.moveTo(cx, cy, duration=move_dur)
            return f"Hovered over {desc} at Center=({cx}, {cy}).{uipi_note}"

        if act == "drag":
            drag_btn = button.strip().lower()
            if drag_btn not in ("left", "right", "middle"):
                raise ValueError(f"Unsupported drag button '{button}'. Use left, right, or middle.")
            drag_dur = max(0.05, min(float(duration), 5.0))
            uipi_note = ""

            sx: int | None = None
            sy: int | None = None
            start_desc = ""
            if x is not None and y is not None:
                if window_title.strip() or hwnd > 0:
                    target_hwnd, title = _resolve_target_hwnd(window_title, hwnd)
                    brought = _bring_hwnd_to_front(target_hwnd)
                    uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought)
                sx, sy = int(x), int(y)
                start_desc = f"({sx}, {sy})"
            elif norm_x is not None and norm_y is not None:
                if window_title.strip() or hwnd > 0:
                    target_hwnd, title = _resolve_target_hwnd(window_title, hwnd)
                    brought = _bring_hwnd_to_front(target_hwnd)
                    uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought)
                sx, sy, vp_label = _norm_to_physical(norm_x, norm_y)
                start_desc = f"({sx}, {sy}) [norm ({norm_x}, {norm_y}) in '{vp_label}']"
            elif any(s.strip() for s in (control_name, automation_id, control_type)):
                candidates = _resolve_candidate_windows(window_title, hwnd)
                target_hwnd, title = candidates[0]
                brought = _bring_hwnd_to_front(target_hwnd)
                uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought)
                resolved = _resolve_control_center(candidates, uipi_note)
                if isinstance(resolved, str):
                    return resolved
                sx, sy, desc, uipi_note = resolved
                start_desc = f"{desc} ({sx}, {sy})"
            else:
                return (
                    "Error: For action='drag', specify start coordinates (`x`, `y` or `norm_x`, `norm_y`) "
                    "or a start control selector."
                )

            ex: int | None = None
            ey: int | None = None
            end_desc = ""
            if to_x is not None and to_y is not None:
                ex, ey = int(to_x), int(to_y)
                end_desc = f"({ex}, {ey})"
            elif to_norm_x is not None and to_norm_y is not None:
                ex, ey, vp_label = _norm_to_physical(to_norm_x, to_norm_y)
                end_desc = f"({ex}, {ey}) [norm ({to_norm_x}, {to_norm_y}) in '{vp_label}']"
            else:
                return (
                    "Error: For action='drag', specify end coordinates (`to_x`, `to_y` or `to_norm_x`, `to_norm_y`)."
                )

            pyautogui.moveTo(sx, sy)
            pyautogui.dragTo(ex, ey, duration=drag_dur, button=drag_btn)
            return f"Dragged ({drag_btn}, {drag_dur:.2f}s) from {start_desc} to {end_desc}.{uipi_note}"

        if act in ("click_control", "set_text"):
            candidates = _resolve_candidate_windows(window_title, hwnd)
            target_hwnd, title = candidates[0]
            brought = _bring_hwnd_to_front(target_hwnd)
            uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought)

            has_selector = any(s.strip() for s in (control_name, automation_id, control_type))
            if act == "set_text" and not has_selector:
                _paste_unicode_text(text, clear_first=clear_first, press_enter=press_enter)
                return (
                    f"Typed text ({len(text)} chars, press_enter={press_enter}) into active focus "
                    f"of '{title}'.{uipi_note}"
                )

            if not has_selector:
                return "Error: Specify at least one of `control_name`, `automation_id`, or `control_type`."

            with auto.UIAutomationInitializerInThread():
                root_ctrl, attached_hwnd, attached_title, attach_err = _attach_uia_control(candidates)
                if not root_ctrl:
                    err_detail = f" ({attach_err})" if attach_err else ""
                    return (
                        f"Error: Could not attach UIAutomation to '{attached_title}' "
                        f"(hwnd={attached_hwnd}){err_detail}.{uipi_note}"
                    )
                if attached_hwnd != target_hwnd:
                    target_hwnd, title = attached_hwnd, attached_title
                    brought = _bring_hwnd_to_front(target_hwnd)
                    uipi_note = _uipi_diagnostic(target_hwnd, title, brought_to_front=brought)
                matches = _find_matching_controls(
                    root_ctrl,
                    control_name=control_name,
                    automation_id=automation_id,
                    control_type=control_type,
                )
                if not matches:
                    return (
                        f"Error: No matching control found in '{title}' "
                        f"(name='{control_name}', id='{automation_id}', type='{control_type}'). "
                        f"Call `inspect_ui_tree` to verify exact control names/types.{uipi_note}"
                    )
                idx = max(0, min(index, len(matches) - 1))
                ctrl = matches[idx]
                cname = ctrl.Name or ""
                ctype = ctrl.ControlTypeName or ""

                # 1) Prefer UIAutomation pattern invocation first
                if act == "click_control" and button.strip().lower() == "left":
                    try:
                        inv = ctrl.GetPattern(auto.PatternId.InvokePattern)
                        if isinstance(inv, auto.InvokePattern):
                            inv.Invoke()
                            return (
                                f"Invoked [{ctype}] Name='{cname}' via UIAutomation InvokePattern "
                                f"(match {idx + 1}/{len(matches)} in '{title}').{uipi_note}"
                            )
                    except Exception:
                        pass

                if act == "set_text" and not press_enter and clear_first:
                    try:
                        vp = ctrl.GetPattern(auto.PatternId.ValuePattern)
                        if isinstance(vp, auto.ValuePattern) and not vp.IsReadOnly:
                            vp.SetValue(text)
                            return (
                                f"Set text on [{ctype}] Name='{cname}' via UIAutomation ValuePattern."
                                f"{uipi_note}"
                            )
                    except Exception:
                        pass

                # 2) Validate control geometry before any mouse click to avoid (0, 0) Fail-Safe
                rect = ctrl.BoundingRectangle
                w = rect.right - rect.left
                h = rect.bottom - rect.top
                cx = rect.left + w // 2
                cy = rect.top + h // 2
                if w <= 0 or h <= 0 or (cx == 0 and cy == 0):
                    try:
                        sip = ctrl.GetPattern(auto.PatternId.ScrollItemPattern)
                        if isinstance(sip, auto.ScrollItemPattern):
                            sip.ScrollIntoView()
                            time.sleep(0.1)
                            rect = ctrl.BoundingRectangle
                            w = rect.right - rect.left
                            h = rect.bottom - rect.top
                            cx = rect.left + w // 2
                            cy = rect.top + h // 2
                    except Exception:
                        pass

                if w <= 0 or h <= 0 or (cx == 0 and cy == 0):
                    return (
                        f"Error: Control [{ctype}] Name='{cname}' in '{title}' is hidden, collapsed, or "
                        f"off-screen (rect=({rect.left},{rect.top},{rect.right},{rect.bottom}), center=({cx},{cy})) "
                        "and did not support direct UIAutomation pattern invocation. Refused to click (0, 0) "
                        f"to prevent triggering Fail-Safe.{uipi_note}"
                    )

                if act == "click_control":
                    _do_mouse_click(cx, cy, button)
                    return (
                        f"Clicked ({button}) [{ctype}] Name='{cname}' at Center=({cx}, {cy}) "
                        f"(match {idx + 1}/{len(matches)} in '{title}').{uipi_note}"
                    )

                _do_mouse_click(cx, cy, "left")
                time.sleep(0.08)
                _paste_unicode_text(text, clear_first=clear_first, press_enter=press_enter)
                return (
                    f"Focused [{ctype}] Name='{cname}' at ({cx}, {cy}) and pasted text "
                    f"({len(text)} chars, press_enter={press_enter}).{uipi_note}"
                )

        return (
            f"Error: Unknown action '{action}'. Supported actions: "
            "activate_window, click_control, set_text, hotkey, click_xy, click_norm, scroll, hover, drag, wait_for_control."
        )

    try:
        if act == "wait_for_control":
            return _run_wait_for_control()
        with GUI_LOCK:
            return _run_ui_interact()
    except pyautogui.FailSafeException:
        logger.warning("ui_interact aborted: PyAutoGUI fail-safe triggered (mouse at screen corner)")
        return "Aborted: PyAutoGUI fail-safe triggered because the mouse cursor was moved to a screen corner."
    except (ValueError, OSError) as exc:
        logger.warning("ui_interact failed (%s): %s", act, exc)
        return f"Error: {exc}"
    except Exception as exc:
        logger.exception("ui_interact unexpected error (%s)", act)
        return f"Error: {type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Tier 3: Visual Screenshot Fallback (Last Resort Only)
# ---------------------------------------------------------------------------
def _copy_pil_image_to_clipboard(img: PILImage.Image) -> bool:
    try:
        output = io.BytesIO()
        img.convert("RGB").save(output, "BMP")
        bmp_data = output.getvalue()[14:]
        win32clipboard.OpenClipboard()
        try:
            win32clipboard.EmptyClipboard()
            win32clipboard.SetClipboardData(win32con.CF_DIB, bmp_data)
        finally:
            win32clipboard.CloseClipboard()
        return True
    except Exception:
        return False


_IMAGE_RETURN_MODES = ("resource", "resource_only", "image", "image_only", "data_uri")


def _normalize_image_return_mode(return_mode: str) -> str:
    mode = return_mode.strip().lower()
    if mode not in _IMAGE_RETURN_MODES:
        raise ValueError(
            f"Unsupported return_mode '{return_mode}'. "
            "Use 'resource', 'resource_only', 'image', 'image_only', or 'data_uri'."
        )
    return mode


def _build_image_content_blocks(
    meta_text: str,
    b64_data: str,
    mime_type: str,
    uri: str,
    mode: str,
) -> list[TextContent | ImageContent | EmbeddedResource]:
    if mode == "resource":
        return [
            TextContent(type="text", text=meta_text),
            EmbeddedResource(
                type="resource",
                resource=BlobResourceContents(
                    uri=uri,
                    mimeType=mime_type,
                    blob=b64_data,
                ),
            ),
        ]
    if mode == "resource_only":
        return [
            EmbeddedResource(
                type="resource",
                resource=BlobResourceContents(
                    uri=uri,
                    mimeType=mime_type,
                    blob=b64_data,
                ),
            )
        ]
    if mode == "image":
        return [
            TextContent(type="text", text=meta_text),
            ImageContent(type="image", data=b64_data, mimeType=mime_type),
        ]
    if mode == "image_only":
        return [ImageContent(type="image", data=b64_data, mimeType=mime_type)]
    return [TextContent(type="text", text=f"{meta_text}\n\ndata:{mime_type};base64,{b64_data}")]


def screenshot_fallback(
    window_title: str = "",
    hwnd: int = 0,
    max_dimension: int = 1366,
    jpeg_quality: int = 78,
    copy_to_clipboard: bool = False,
    return_mode: str = "resource",
) -> list[TextContent | ImageContent | EmbeddedResource]:
    try:
        mode = _normalize_image_return_mode(return_mode)
        SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
        max_dimension = max(640, min(max_dimension, 2560))
        jpeg_quality = max(40, min(jpeg_quality, 95))

        with GUI_LOCK:
            uipi_note = ""
            with mss.MSS() as sct:
                primary = sct.monitors[1]
                virtual_all = sct.monitors[0]

                if window_title.strip() or hwnd > 0:
                    target_hwnd, resolved_title = _resolve_target_hwnd(window_title, hwnd)
                    brought = _bring_hwnd_to_front(target_hwnd)
                    _wait_window_restored(target_hwnd, max_wait=0.6, poll=0.05)
                    uipi_note = _uipi_diagnostic(target_hwnd, resolved_title, brought_to_front=brought)
                    l, t, r, b = win32gui.GetWindowRect(target_hwnd)
                    cl = max(virtual_all["left"], l)
                    ct = max(virtual_all["top"], t)
                    cr = min(virtual_all["left"] + virtual_all["width"], r)
                    cb = min(virtual_all["top"] + virtual_all["height"], b)
                    cw = max(1, cr - cl)
                    ch = max(1, cb - ct)
                    region = {"left": cl, "top": ct, "width": cw, "height": ch}
                    label = f"Window '{resolved_title}' (hwnd={target_hwnd})"
                else:
                    region = {
                        "left": primary["left"],
                        "top": primary["top"],
                        "width": primary["width"],
                        "height": primary["height"],
                    }
                    label = "Primary Monitor"

                raw_shot = sct.grab(region)
                pil_img = PILImage.frombytes("RGB", raw_shot.size, raw_shot.bgra, "raw", "BGRX")

            with STATE_LOCK:
                STATE.last_viewport = CaptureViewport(
                    left=region["left"],
                    top=region["top"],
                    width=region["width"],
                    height=region["height"],
                    label=label,
                    timestamp=time.time(),
                )

            orig_w, orig_h = pil_img.size
            longest = max(orig_w, orig_h)
            if longest > max_dimension:
                scale = max_dimension / float(longest)
                new_w = max(1, int(round(orig_w * scale)))
                new_h = max(1, int(round(orig_h * scale)))
                resized_img = pil_img.resize((new_w, new_h), PILImage.Resampling.LANCZOS)
            else:
                resized_img = pil_img

            buf = io.BytesIO()
            resized_img.save(buf, format="JPEG", quality=jpeg_quality, optimize=True)
            jpeg_bytes = buf.getvalue()

            latest_path = (SCREENSHOT_DIR / "latest_capture.jpg").resolve()
            latest_path.write_bytes(jpeg_bytes)

            copied = _copy_pil_image_to_clipboard(resized_img) if copy_to_clipboard else False

        b64_data = base64.b64encode(jpeg_bytes).decode("ascii")
        meta_text = (
            f"Visual Fallback Captured: {label}\n"
            f"- Physical Screen Region: left={region['left']}, top={region['top']}, "
            f"width={region['width']}, height={region['height']}\n"
            f"- Image Sent: {resized_img.width}x{resized_img.height} image/jpeg "
            f"({format_size(len(jpeg_bytes))}, mode={mode})\n"
            f"- Saved Locally: {latest_path} | Copied to Clipboard: {copied}\n"
            f"- Coordinate Action Rule: Use `ui_interact(action='click_norm', norm_x=X, norm_y=Y)` where "
            f"(0, 0) is top-left and (1000, 1000) is bottom-right of THIS captured image.{uipi_note}"
        )
        return _build_image_content_blocks(
            meta_text=meta_text,
            b64_data=b64_data,
            mime_type="image/jpeg",
            uri=latest_path.as_uri(),
            mode=mode,
        )
    except (ValueError, OSError) as exc:
        logger.warning("screenshot_fallback failed: %s", exc)
        return [TextContent(type="text", text=f"Error: {exc}")]
    except Exception as exc:
        logger.exception("screenshot_fallback unexpected error")
        return [TextContent(type="text", text=f"Error capturing screenshot: {type(exc).__name__}: {exc}")]


def read_image(
    path: str,
    max_dimension: int = 1366,
    jpeg_quality: int = 80,
    output_format: str = "auto",
    return_mode: str = "resource",
    copy_to_clipboard: bool = False,
) -> list[TextContent | ImageContent | EmbeddedResource]:
    try:
        target = resolve_safe_path(path)
        if not target.exists():
            return [TextContent(type="text", text=f"Error: Image file not found: {target}")]
        if target.is_dir():
            return [TextContent(type="text", text=f"Error: '{target}' is a directory, not an image file.")]

        file_size = target.stat().st_size
        if file_size > MAX_IMAGE_FILE_BYTES:
            return [
                TextContent(
                    type="text",
                    text=(
                        f"Error: Image file '{target}' is too large ({format_size(file_size)} > "
                        f"{format_size(MAX_IMAGE_FILE_BYTES)})."
                    ),
                )
            ]

        fmt_opt = output_format.strip().lower()
        if fmt_opt == "jpg":
            fmt_opt = "jpeg"
        if fmt_opt not in ("auto", "jpeg", "png", "webp"):
            return [
                TextContent(
                    type="text",
                    text=f"Error: Unsupported output_format '{output_format}'. Use 'auto', 'jpeg', 'png', or 'webp'.",
                )
            ]

        mode = _normalize_image_return_mode(return_mode)

        max_dimension = max(64, min(max_dimension, 4096))
        jpeg_quality = max(40, min(jpeg_quality, 95))

        with PILImage.open(target) as raw_img:
            src_format = (raw_img.format or "").upper()
            transposed = ImageOps.exif_transpose(raw_img)
            orig_w, orig_h = transposed.size
            longest = max(orig_w, orig_h)
            if longest > max_dimension:
                scale = max_dimension / float(longest)
                new_w = max(1, int(round(orig_w * scale)))
                new_h = max(1, int(round(orig_h * scale)))
                resized_img = transposed.resize((new_w, new_h), PILImage.Resampling.LANCZOS)
            else:
                resized_img = transposed.copy()

        if fmt_opt == "auto":
            if src_format == "PNG":
                out_fmt = "png"
            elif src_format == "WEBP":
                out_fmt = "webp"
            else:
                out_fmt = "jpeg"
        else:
            out_fmt = fmt_opt

        buf = io.BytesIO()
        if out_fmt == "jpeg":
            if resized_img.mode in ("RGBA", "LA", "PA"):
                bg = PILImage.new("RGB", resized_img.size, (255, 255, 255))
                alpha = resized_img.convert("RGBA")
                bg.paste(alpha, mask=alpha.split()[3])
                save_img = bg
            else:
                save_img = resized_img.convert("RGB")
            save_img.save(buf, format="JPEG", quality=jpeg_quality, optimize=True)
            mime_type = "image/jpeg"
        elif out_fmt == "png":
            resized_img.save(buf, format="PNG", optimize=True)
            mime_type = "image/png"
        else:
            resized_img.save(buf, format="WEBP", quality=jpeg_quality)
            mime_type = "image/webp"

        img_bytes = buf.getvalue()
        b64_data = base64.b64encode(img_bytes).decode("ascii")

        copied = False
        if copy_to_clipboard:
            with GUI_LOCK:
                copied = _copy_pil_image_to_clipboard(resized_img)

        meta_text = (
            f"Image Loaded: {target}\n"
            f"- Original: {orig_w}x{orig_h} ({src_format or 'unknown'}, {format_size(file_size)})\n"
            f"- Sent: {resized_img.width}x{resized_img.height} {mime_type} "
            f"({format_size(len(img_bytes))}, base64={len(b64_data)} chars, mode={mode})\n"
            f"- Copied to Clipboard: {copied}"
        )

        return _build_image_content_blocks(
            meta_text=meta_text,
            b64_data=b64_data,
            mime_type=mime_type,
            uri=target.as_uri(),
            mode=mode,
        )
    except UnidentifiedImageError:
        return [TextContent(type="text", text=f"Error: '{path}' is not a valid or supported image file.")]
    except (PermissionError, ValueError, OSError) as exc:
        logger.warning("read_image failed (%s): %s", path, exc)
        return [TextContent(type="text", text=f"Error: {exc}")]
    except Exception as exc:
        logger.exception("read_image unexpected error (%s)", path)
        return [TextContent(type="text", text=f"Error reading image: {type(exc).__name__}: {exc}")]


def register_gui_tools(mcp_server: MCPServer) -> None:
    mcp_server.tool(
        description="[TIER 2 - GUI] List all visible Windows desktop application windows with their `hwnd`, title, PID, class, and screen coordinates."
    )(list_windows)
    mcp_server.tool(
        description="[TIER 2 - GUI] Export a window's UI Automation accessibility control tree as compact plain text (0 vision tokens). Use BEFORE considering any screenshot!"
    )(inspect_ui_tree)
    mcp_server.tool(
        description=(
            "[TIER 2 - GUI ACTION] Interact with Windows GUI applications. "
            "Supported `action` values:\n"
            "- 'activate_window': Bring target window to foreground.\n"
            "- 'click_control': Click control matched by `control_name`, `automation_id`, and/or `control_type` (0-based `index`).\n"
            "- 'set_text': Input Unicode/Chinese `text` into matched control (or current focus if no selector).\n"
            "- 'hotkey': Press keyboard shortcut like 'ctrl+s', 'alt+f4', 'enter', 'ctrl+shift+n'.\n"
            "- 'click_xy': Click physical screen coordinates (`x`, `y`).\n"
            "- 'click_norm': Click 0~1000 normalized coordinates (`norm_x`, `norm_y`) relative to the last `screenshot_fallback` viewport.\n"
            "- 'scroll': Scroll mouse wheel by `scroll_steps` (positive=up, negative=down).\n"
            "- 'hover': Move mouse cursor without clicking to matched control center, physical (`x`, `y`), or normalized (`norm_x`, `norm_y`).\n"
            "- 'drag': Drag smoothly over `duration` seconds from start (`x`/`y`, `norm_x`/`norm_y`, or matched control) to end (`to_x`/`to_y` or `to_norm_x`/`to_norm_y`).\n"
            "- 'wait_for_control': Poll target window until matching control appears (up to `timeout_seconds`, max 30s, every `poll_interval`s).\n"
            "Mouse `button` supports: 'left' | 'right' | 'middle' | 'double' (default: 'left'; drag supports left/right/middle)."
        )
    )(ui_interact)
    mcp_server.tool(
        description=(
            "[TIER 3 - LAST RESORT VISUAL FALLBACK ONLY] Capture a compressed JPEG screenshot of a specific window "
            "or the primary monitor. DO NOT call this tool unless `run_powershell` (Tier 1) and `inspect_ui_tree` "
            "(Tier 2) both failed to expose the required UI (e.g., custom-drawn Canvas/DirectX apps, games, or image content). "
            "Defaults to `return_mode='resource'` ([TextContent, EmbeddedResource(Blob)]) for Gemini Web compatibility "
            "(also supports 'resource_only', 'image', 'image_only', 'data_uri'). "
            "To click targets seen in this image, pass 0~1000 normalized coordinates to `ui_interact(action='click_norm', norm_x=..., norm_y=...)`."
        )
    )(screenshot_fallback)
    mcp_server.tool(
        description=(
            "[TIER 3 - IMAGE FILE READER] Read a local image file (PNG/JPEG/WEBP/BMP/GIF) safely within allowed roots "
            "and return it as MCP multimodal content. Supports `output_format` ('auto'|'jpeg'|'png'|'webp'), "
            "`max_dimension` (default 1366), `jpeg_quality` (default 80), `copy_to_clipboard` (default False), and "
            "`return_mode` (default 'resource'=[TextContent,EmbeddedResource(Blob)] for Gemini Web compatibility; "
            "also supports 'resource_only', 'image', 'image_only', 'data_uri')."
        )
    )(read_image)
