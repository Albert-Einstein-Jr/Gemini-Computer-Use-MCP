"""
Tier 1 (CLI, Background Process Manager, & Structured File/Search Tools)
for Local Agent MCP Server.
"""

from __future__ import annotations

import atexit
import fnmatch
import json
import os
import platform
import re
import secrets
import subprocess
import sys
import threading
import time
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pyautogui
import win32gui
from mcp.server.mcpserver import MCPServer

from config import (
    MAX_READ_FILE_BYTES,
    SKIP_DIRS,
    STATE,
    STATE_LOCK,
    _check_ps_command_safety,
    _is_current_process_admin,
    _kill_process_tree,
    decode_bytes_smart,
    format_size,
    is_sensitive_server_file,
    logger,
    read_text_smart,
    resolve_safe_path,
    truncate_output,
)


# ---------------------------------------------------------------------------
# Environment & Synchronous PowerShell Tools
# ---------------------------------------------------------------------------
def get_environment_info() -> str:
    sw, sh = pyautogui.size()
    fg_hwnd = win32gui.GetForegroundWindow()
    if fg_hwnd:
        fg_title = win32gui.GetWindowText(fg_hwnd) or "(untitled)"
        fg_desc = f"{fg_title} (hwnd={fg_hwnd})"
    else:
        fg_desc = "(none - no focused window, lock screen, or UAC/elevated desktop active) (hwnd=0)"
    roots = [str(r) for r in STATE.allowed_roots] if STATE.allowed_roots else ["(unrestricted)"]
    with STATE_LOCK:
        cur_workdir = str(STATE.workdir)
        vp = STATE.last_viewport
    info = {
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "python": sys.version.split()[0],
        "is_admin": _is_current_process_admin(),
        "physical_screen_size": f"{sw}x{sh}",
        "current_workdir": cur_workdir,
        "allowed_roots": roots,
        "foreground_window": fg_desc,
        "last_capture_viewport": {
            "label": vp.label,
            "rect": [
                vp.left,
                vp.top,
                vp.width,
                vp.height,
            ],
        },
        "pyautogui_failsafe": pyautogui.FAILSAFE,
    }
    return json.dumps(info, ensure_ascii=False, indent=2)


def set_working_directory(path: str) -> str:
    try:
        target = resolve_safe_path(path)
        if not target.exists() or not target.is_dir():
            return f"Error: Directory does not exist: {target}"
        with STATE_LOCK:
            STATE.workdir = target
            updated = STATE.workdir
        return f"Working directory updated to: {updated}"
    except (PermissionError, OSError) as exc:
        return f"Error: {exc}"


def run_powershell(
    command: str,
    cwd: str = "",
    timeout_seconds: int = 30,
) -> str:
    cmd_preview = " ".join(command.split())[:200]
    if STATE.powershell_mode == "disabled":
        logger.warning("AUDIT run_powershell BLOCKED reason=disabled cmd=%r", cmd_preview)
        return (
            "Blocked by safety policy: run_powershell is disabled (MCP_POWERSHELL_MODE=disabled)."
        )

    try:
        if cwd.strip():
            work_dir = resolve_safe_path(cwd)
        else:
            with STATE_LOCK:
                work_dir = STATE.workdir
    except (PermissionError, OSError) as exc:
        logger.warning("AUDIT run_powershell BLOCKED cwd=%r reason=path_denied cmd=%r", cwd, cmd_preview)
        return f"Error: {exc}"

    if not work_dir.exists() or not work_dir.is_dir():
        return f"Error: Working directory not found: {work_dir}"

    blocked_reason = _check_ps_command_safety(command, work_dir)
    if blocked_reason:
        logger.warning(
            "AUDIT run_powershell BLOCKED cwd=%s reason=%s cmd=%r",
            work_dir,
            blocked_reason,
            cmd_preview,
        )
        return (
            f"Blocked by safety policy: {blocked_reason}. "
            "Adjust MCP_BLOCK_DANGEROUS_COMMANDS / MCP_POWERSHELL_MODE in .env only if intentional."
        )

    timeout_seconds = max(1, min(timeout_seconds, 300))
    utf8_prefix = (
        "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
    )
    wrapped_cmd = utf8_prefix + command

    start_ts = time.perf_counter()
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                wrapped_cmd,
            ],
            cwd=str(work_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        stdout_str, stderr_str = proc.communicate(timeout=timeout_seconds)
        elapsed = time.perf_counter() - start_ts
        logger.info(
            "AUDIT run_powershell cwd=%s exit=%s duration=%.2fs cmd=%r",
            work_dir,
            proc.returncode,
            elapsed,
            cmd_preview,
        )
        parts = [f"Exit Code: {proc.returncode} (Duration: {elapsed:.2f}s, CWD: {work_dir})"]
        if stdout_str.strip():
            parts.append(f"--- STDOUT ---\n{truncate_output(stdout_str.rstrip())}")
        if stderr_str.strip():
            parts.append(f"--- STDERR ---\n{truncate_output(stderr_str.rstrip())}")
        if not stdout_str.strip() and not stderr_str.strip():
            parts.append("(No output)")
        return "\n".join(parts)
    except subprocess.TimeoutExpired:
        elapsed = time.perf_counter() - start_ts
        out = ""
        err = ""
        if proc is not None:
            _kill_process_tree(proc.pid)
            try:
                out, err = proc.communicate(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:
                            pass
        logger.warning(
            "AUDIT run_powershell TIMEOUT cwd=%s duration=%.2fs cmd=%r",
            work_dir,
            elapsed,
            cmd_preview,
        )
        return (
            f"Error: Command timed out after {timeout_seconds}s in {work_dir} (process tree terminated).\n"
            f"Partial STDOUT:\n{truncate_output(out or '')}\nPartial STDERR:\n{truncate_output(err or '')}"
        )
    except Exception as exc:
        if proc is not None and proc.poll() is None:
            _kill_process_tree(proc.pid)
        logger.warning(
            "AUDIT run_powershell ERROR cwd=%s err=%s cmd=%r",
            work_dir,
            exc,
            cmd_preview,
        )
        return f"Error executing PowerShell command: {exc}"


# ---------------------------------------------------------------------------
# Background / Long-Running Process Manager
# ---------------------------------------------------------------------------
MAX_BG_JOBS = 5
MAX_BG_HISTORY = 20
BG_LOG_MAX_LINES = 2000


@dataclass
class BackgroundJob:
    job_id: str
    label: str
    command: str
    cwd: str
    pid: int
    proc: subprocess.Popen[str]
    started_at: float
    output_lines: deque[str]
    lock: threading.Lock
    ended_at: float | None = None
    return_code: int | None = None


class BackgroundProcessManager:
    """Thread-safe manager for long-running PowerShell background jobs with ring-buffered output."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, BackgroundJob] = {}

    def _refresh_job(self, job: BackgroundJob) -> bool:
        rc = job.proc.poll()
        if rc is not None:
            if job.return_code is None:
                job.return_code = rc
            if job.ended_at is None:
                job.ended_at = time.time()
            return False
        return True

    def _pump_stream(self, job: BackgroundJob, stream: Any, prefix: str) -> None:
        if stream is None:
            return
        try:
            for line in stream:
                text_line = line.rstrip("\r\n")
                entry = f"{prefix}{text_line}" if prefix else text_line
                with job.lock:
                    job.output_lines.append(entry)
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass
            self._refresh_job(job)

    def _prune_history_locked(self) -> None:
        if len(self._jobs) <= MAX_BG_HISTORY:
            return
        exited = [
            (jid, j.ended_at or j.started_at)
            for jid, j in self._jobs.items()
            if not self._refresh_job(j)
        ]
        exited.sort(key=lambda item: item[1])
        while len(self._jobs) > MAX_BG_HISTORY and exited:
            old_id, _ = exited.pop(0)
            self._jobs.pop(old_id, None)

    def start(self, command: str, cwd: str = "", label: str = "") -> str:
        cmd_preview = " ".join(command.split())[:200]
        if STATE.powershell_mode == "disabled":
            logger.warning("AUDIT start_background_process BLOCKED reason=disabled cmd=%r", cmd_preview)
            return (
                "Blocked by safety policy: background PowerShell execution is disabled "
                "(MCP_POWERSHELL_MODE=disabled)."
            )

        try:
            if cwd.strip():
                work_dir = resolve_safe_path(cwd)
            else:
                with STATE_LOCK:
                    work_dir = STATE.workdir
        except (PermissionError, OSError) as exc:
            logger.warning("AUDIT start_background_process BLOCKED cwd=%r reason=path_denied cmd=%r", cwd, cmd_preview)
            return f"Error: {exc}"

        if not work_dir.exists() or not work_dir.is_dir():
            return f"Error: Working directory not found: {work_dir}"

        blocked_reason = _check_ps_command_safety(command, work_dir)
        if blocked_reason:
            logger.warning(
                "AUDIT start_background_process BLOCKED cwd=%s reason=%s cmd=%r",
                work_dir,
                blocked_reason,
                cmd_preview,
            )
            return (
                f"Blocked by safety policy: {blocked_reason}. "
                "Adjust MCP_BLOCK_DANGEROUS_COMMANDS / MCP_POWERSHELL_MODE in .env only if intentional."
            )

        with self._lock:
            running_count = sum(1 for j in self._jobs.values() if self._refresh_job(j))
            if running_count >= MAX_BG_JOBS:
                return (
                    f"Error: Maximum concurrent background jobs ({MAX_BG_JOBS}) reached. "
                    "Call `list_background_processes` and `stop_background_process` to free a slot."
                )

            utf8_prefix = (
                "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
                "$OutputEncoding = [System.Text.Encoding]::UTF8; "
            )
            wrapped_cmd = utf8_prefix + command
            try:
                proc = subprocess.Popen(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-Command",
                        wrapped_cmd,
                    ],
                    cwd=str(work_dir),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
                )
            except Exception as exc:
                logger.warning("AUDIT start_background_process ERROR cwd=%s err=%s cmd=%r", work_dir, exc, cmd_preview)
                return f"Error starting background process: {exc}"

            job_id = f"bg-{secrets.token_hex(4)}"
            job = BackgroundJob(
                job_id=job_id,
                label=label.strip() or cmd_preview[:40],
                command=cmd_preview,
                cwd=str(work_dir),
                pid=proc.pid,
                proc=proc,
                started_at=time.time(),
                output_lines=deque(maxlen=BG_LOG_MAX_LINES),
                lock=threading.Lock(),
            )
            self._jobs[job_id] = job
            self._prune_history_locked()

        threading.Thread(
            target=self._pump_stream,
            args=(job, job.proc.stdout, ""),
            daemon=True,
            name=f"{job_id}-stdout",
        ).start()
        threading.Thread(
            target=self._pump_stream,
            args=(job, job.proc.stderr, "[stderr] "),
            daemon=True,
            name=f"{job_id}-stderr",
        ).start()

        logger.info(
            "AUDIT start_background_process job_id=%s pid=%s cwd=%s cmd=%r",
            job_id,
            job.pid,
            work_dir,
            cmd_preview,
        )
        return (
            f"Started background process:\n"
            f"- job_id : {job_id}\n"
            f"- label  : {job.label}\n"
            f"- pid    : {job.pid}\n"
            f"- cwd    : {job.cwd}\n"
            f"- status : running\n"
            f"Use `get_background_process_output(job_id='{job_id}')` to inspect logs "
            f"or `stop_background_process(job_id='{job_id}')` to stop it."
        )

    def get_output(self, job_id: str, tail_lines: int = 100) -> str:
        tail_lines = max(1, min(int(tail_lines), 500))
        with self._lock:
            job = self._jobs.get(job_id.strip())
        if not job:
            return f"Error: Unknown background job_id '{job_id}'. Call `list_background_processes` to see active jobs."

        running = self._refresh_job(job)
        status = "running" if running else "exited"
        end_ts = time.time() if running else (job.ended_at or time.time())
        elapsed = max(0.0, end_ts - job.started_at)

        with job.lock:
            total_buffered = len(job.output_lines)
            recent = list(job.output_lines)[-tail_lines:]

        header = (
            f"Job: {job.job_id} ({job.label})\n"
            f"- status    : {status}\n"
            f"- pid       : {job.pid}\n"
            f"- exit_code : {job.return_code if not running else 'N/A'}\n"
            f"- duration  : {elapsed:.2f}s\n"
            f"- cwd       : {job.cwd}\n"
            f"- buffered  : {total_buffered} line(s) (showing last {len(recent)})"
        )
        if not recent:
            return f"{header}\n(No output yet)"
        body = truncate_output("\n".join(recent), limit=25000)
        return f"{header}\n--- OUTPUT ---\n{body}"

    def stop(self, job_id: str) -> str:
        with self._lock:
            job = self._jobs.get(job_id.strip())
        if not job:
            return f"Error: Unknown background job_id '{job_id}'. Call `list_background_processes` to see active jobs."

        if not self._refresh_job(job):
            return (
                f"Background job '{job.job_id}' ({job.label}) had already exited "
                f"(exit_code={job.return_code})."
            )

        _kill_process_tree(job.pid)
        try:
            job.proc.wait(timeout=3)
        except Exception:
            try:
                job.proc.kill()
            except Exception:
                pass
        self._refresh_job(job)
        if job.ended_at is None:
            job.ended_at = time.time()
        logger.info("AUDIT stop_background_process job_id=%s pid=%s exit=%s", job.job_id, job.pid, job.return_code)
        return (
            f"Stopped background job '{job.job_id}' ({job.label}, pid={job.pid}) "
            f"and terminated its entire process tree (exit_code={job.return_code})."
        )

    def list_jobs(self) -> str:
        with self._lock:
            jobs = list(self._jobs.values())
        if not jobs:
            return "No background processes recorded."

        lines: list[str] = [f"Background Processes ({len(jobs)} total, max concurrent={MAX_BG_JOBS}):"]
        for job in sorted(jobs, key=lambda j: j.started_at, reverse=True):
            running = self._refresh_job(job)
            status = "RUNNING" if running else f"EXITED({job.return_code})"
            end_ts = time.time() if running else (job.ended_at or time.time())
            elapsed = max(0.0, end_ts - job.started_at)
            lines.append(
                f"- {job.job_id} | [{status}] | PID={job.pid} | {elapsed:.1f}s | "
                f"Label=\"{job.label}\" | CWD={job.cwd} | Cmd={job.command[:80]}"
            )
        return "\n".join(lines)

    def stop_all(self) -> None:
        with self._lock:
            jobs = list(self._jobs.values())
        for job in jobs:
            if self._refresh_job(job):
                logger.info("Cleaning up background job %s (PID=%s) on server shutdown", job.job_id, job.pid)
                _kill_process_tree(job.pid)
                try:
                    job.proc.wait(timeout=2)
                except Exception:
                    try:
                        job.proc.kill()
                    except Exception:
                        pass
                self._refresh_job(job)


BG_MANAGER = BackgroundProcessManager()
atexit.register(BG_MANAGER.stop_all)


def start_background_process(
    command: str,
    cwd: str = "",
    label: str = "",
) -> str:
    return BG_MANAGER.start(command=command, cwd=cwd, label=label)


def get_background_process_output(
    job_id: str,
    tail_lines: int = 100,
) -> str:
    return BG_MANAGER.get_output(job_id=job_id, tail_lines=tail_lines)


def stop_background_process(job_id: str) -> str:
    return BG_MANAGER.stop(job_id=job_id)


def list_background_processes() -> str:
    return BG_MANAGER.list_jobs()


# ---------------------------------------------------------------------------
# Structured Workspace File & Search Tools
# ---------------------------------------------------------------------------
def list_directory(
    path: str = ".",
    recursive: bool = False,
    max_entries: int = 200,
) -> str:
    try:
        target = resolve_safe_path(path)
        if not target.exists():
            return f"Error: Path does not exist: {target}"
        if not target.is_dir():
            return f"Error: Path is a file, not a directory: {target}"

        max_entries = max(1, min(max_entries, 1000))
        entries: list[str] = []
        truncated = False

        if not recursive:
            items = sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
            for item in items:
                if not item.is_dir() and is_sensitive_server_file(item):
                    continue
                if len(entries) >= max_entries:
                    truncated = True
                    break
                if item.is_dir():
                    entries.append(f"[DIR]  {item.name}/")
                else:
                    try:
                        sz = format_size(item.stat().st_size)
                    except OSError:
                        sz = "?"
                    entries.append(f"[FILE] {item.name} ({sz})")
        else:
            for root, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                rel_root = Path(root).relative_to(target)
                prefix = "" if str(rel_root) == "." else f"{rel_root.as_posix()}/"
                for d in dirs:
                    if len(entries) >= max_entries:
                        truncated = True
                        break
                    entries.append(f"[DIR]  {prefix}{d}/")
                if truncated:
                    break
                for f in sorted(files, key=str.lower):
                    fp = Path(root) / f
                    if is_sensitive_server_file(fp):
                        continue
                    if len(entries) >= max_entries:
                        truncated = True
                        break
                    try:
                        sz = format_size(fp.stat().st_size)
                    except OSError:
                        sz = "?"
                    entries.append(f"[FILE] {prefix}{f} ({sz})")
                if truncated:
                    break

        header = f"Directory: {target} ({len(entries)} entries shown" + (", truncated)" if truncated else ")")
        return header + "\n" + ("\n".join(entries) if entries else "(empty directory)")
    except (PermissionError, OSError) as exc:
        return f"Error: {exc}"


def read_file(
    path: str,
    start_line: int = 1,
    end_line: int = 400,
) -> str:
    try:
        target = resolve_safe_path(path)
        if not target.exists():
            return f"Error: File not found: {target}"
        if target.is_dir():
            return f"Error: '{target}' is a directory. Use `list_directory` instead."

        file_size = target.stat().st_size
        if file_size > MAX_READ_FILE_BYTES:
            return (
                f"Error: File '{target}' is too large ({format_size(file_size)} > "
                f"{format_size(MAX_READ_FILE_BYTES)}). Use `run_powershell` (e.g. Get-Content / Select-Object) "
                "to inspect specific chunks instead."
            )

        with target.open("rb") as f:
            head = f.read(4096)
        is_utf16_bom = head.startswith((b"\xff\xfe", b"\xfe\xff"))
        if not is_utf16_bom and b"\x00" in head:
            if target.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".tif", ".tiff", ".ico"}:
                return (
                    f"Error: '{target}' appears to be a binary file and cannot be read as text. "
                    "Use `read_image` instead."
                )
            return f"Error: '{target}' appears to be a binary file and cannot be read as text."

        text, enc = read_text_smart(target)
        lines = text.splitlines()
        total = len(lines)
        if total == 0:
            return f"File: {target} (empty file, encoding={enc})"

        if start_line > total:
            return f"File: {target} has only {total} lines; requested start_line={start_line} is out of range."

        s = max(1, start_line)
        e = min(total, max(s, end_line))
        if e - s + 1 > 800:
            e = s + 799

        numbered = [f"{idx}: {lines[idx - 1]}" for idx in range(s, e + 1)]
        header = f"File: {target} (Showing lines {s}-{e} of {total}, encoding={enc})"
        return header + "\n" + "\n".join(numbered)
    except (PermissionError, OSError) as exc:
        return f"Error: {exc}"


def write_file(
    path: str,
    content: str,
    overwrite: bool = True,
    append: bool = False,
) -> str:
    try:
        target = resolve_safe_path(path)
        if target.exists() and target.is_dir():
            return f"Error: '{target}' is a directory, not a file."
        if target.exists() and not overwrite and not append:
            return f"Error: File already exists and overwrite=False: {target}"

        target.parent.mkdir(parents=True, exist_ok=True)
        mode = "a" if append else "w"
        with target.open(mode, encoding="utf-8", newline="\n") as f:
            f.write(content)

        action = "Appended to" if append else "Wrote"
        return f"{action} {target} ({len(content)} chars, total size {format_size(target.stat().st_size)})"
    except (PermissionError, OSError) as exc:
        return f"Error: {exc}"


def edit_file(
    path: str,
    old_text: str,
    new_text: str,
    replace_all: bool = False,
) -> str:
    try:
        target = resolve_safe_path(path)
        if not target.exists() or target.is_dir():
            return f"Error: File not found: {target}"
        if not old_text:
            return "Error: `old_text` must not be empty."

        raw_text, enc = read_text_smart(target)
        uses_crlf = "\r\n" in raw_text
        norm_content = raw_text.replace("\r\n", "\n")
        norm_old = old_text.replace("\r\n", "\n")
        norm_new = new_text.replace("\r\n", "\n")

        count = norm_content.count(norm_old)
        if count == 0:
            return (
                f"Error: `old_text` was not found in {target}. "
                "Call `read_file` first to inspect exact surrounding lines and indentation."
            )
        if count > 1 and not replace_all:
            return (
                f"Error: `old_text` matched {count} occurrences in {target}. "
                "Include more surrounding context lines to make `old_text` unique, or set `replace_all=True`."
            )

        updated = (
            norm_content.replace(norm_old, norm_new)
            if replace_all
            else norm_content.replace(norm_old, norm_new, 1)
        )
        if uses_crlf:
            updated = updated.replace("\n", "\r\n")

        write_enc = "utf-8" if enc == "utf-8-replace" else enc
        target.write_bytes(updated.encode(write_enc))
        replaced_n = count if replace_all else 1
        return f"Successfully replaced {replaced_n} occurrence(s) in {target}."
    except (PermissionError, OSError) as exc:
        return f"Error: {exc}"


def _iter_searchable_files(target: Path, file_pattern: str) -> Iterator[Path]:
    if target.is_file():
        if not is_sensitive_server_file(target):
            yield target
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            if fnmatch.fnmatch(fname, file_pattern):
                fp = Path(root) / fname
                if not is_sensitive_server_file(fp):
                    yield fp


def grep_search(
    query: str,
    path: str = ".",
    file_pattern: str = "*",
    is_regex: bool = False,
    case_sensitive: bool = False,
    max_results: int = 100,
) -> str:
    try:
        target = resolve_safe_path(path)
        if not target.exists():
            return f"Error: Path not found: {target}"
    except (PermissionError, OSError) as exc:
        return f"Error: {exc}"

    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        pattern = re.compile(query if is_regex else re.escape(query), flags)
    except re.error as exc:
        return f"Error: Invalid regex '{query}': {exc}"

    max_results = max(1, min(max_results, 500))
    matches: list[str] = []

    for fp in _iter_searchable_files(target, file_pattern):
        try:
            if fp.stat().st_size > MAX_READ_FILE_BYTES:
                continue
            raw = fp.read_bytes()
            is_utf16_bom = raw[:2] in (b"\xff\xfe", b"\xfe\xff")
            if not is_utf16_bom and b"\x00" in raw[:4096]:
                continue
            text, _ = decode_bytes_smart(raw)
        except OSError:
            continue

        rel = fp.relative_to(target) if target.is_dir() else fp.name
        for lineno, line in enumerate(text.splitlines(), start=1):
            if pattern.search(line):
                snippet = line.strip()
                if len(snippet) > 220:
                    snippet = snippet[:220] + "..."
                matches.append(f"{rel}:{lineno}: {snippet}")
                if len(matches) >= max_results:
                    return (
                        f"Found {len(matches)}+ matches (truncated at {max_results}):\n"
                        + "\n".join(matches)
                    )

    if not matches:
        return f"No matches found for '{query}' under {target} (filter='{file_pattern}')."
    return f"Found {len(matches)} match(es):\n" + "\n".join(matches)


def register_cli_tools(mcp_server: MCPServer) -> None:
    mcp_server.tool(
        description="Get local machine status: OS version, admin privilege status, physical screen size, active foreground window, current working directory, and safety settings."
    )(get_environment_info)
    mcp_server.tool(
        description="Change the default working directory used by `run_powershell` and relative file paths."
    )(set_working_directory)
    mcp_server.tool(
        description="[TIER 1 - CLI] Execute a Windows PowerShell command cleanly with UTF-8 encoding. Preferred for system tasks, CLI tools, Git, process control, and COM automation."
    )(run_powershell)
    mcp_server.tool(
        description=(
            "[TIER 1 - CLI BACKGROUND] Start a long-running or watch-mode PowerShell process in the background "
            "(e.g. dev servers like `uvicorn`, `vite`, `npm run dev`, `tsc --watch`). "
            "Returns a `job_id` for checking real-time output or stopping the entire process tree later."
        )
    )(start_background_process)
    mcp_server.tool(
        description=(
            "[TIER 1 - CLI BACKGROUND] Check status (running/exited, exit code, duration) and read the latest "
            "`tail_lines` of merged stdout/stderr output from a background process started by `start_background_process`."
        )
    )(get_background_process_output)
    mcp_server.tool(
        description=(
            "[TIER 1 - CLI BACKGROUND] Stop a background process and terminate its entire child process tree "
            "(using `taskkill /T /F`), releasing any bound ports immediately."
        )
    )(stop_background_process)
    mcp_server.tool(
        description="[TIER 1 - CLI BACKGROUND] List all running and recently exited background processes."
    )(list_background_processes)
    mcp_server.tool(
        description="[TIER 1 - FILE] List files and directories at `path`. Skips noisy build/cache folders (.git, .venv, node_modules) when `recursive=True`."
    )(list_directory)
    mcp_server.tool(
        description="[TIER 1 - FILE] Read a text file with 1-based line numbers (supports UTF-8 and Chinese GB18030). Use `start_line` and `end_line` to paginate large files."
    )(read_file)
    mcp_server.tool(
        description="[TIER 1 - FILE] Create, overwrite, or append to a UTF-8 text file. Parent directories are created automatically."
    )(write_file)
    mcp_server.tool(
        description="[TIER 1 - FILE] Precisely edit an existing file by replacing `old_text` with `new_text` (like Antigravity's edit_file). Handles Windows CRLF/LF differences automatically."
    )(edit_file)
    mcp_server.tool(
        description="[TIER 1 - SEARCH] Search text or regex across files under `path` (similar to ripgrep/grep). Skips binary files and .git/.venv/node_modules."
    )(grep_search)
