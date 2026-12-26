"""
Configuration, runtime state, logging, path security, and encoding helpers
for Local Agent MCP Server.

IMPORTANT: This module MUST be imported before GUI/screen libraries so Windows
High-DPI awareness is initialized first.
"""

from __future__ import annotations

import ctypes
import io
import logging
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from logging.handlers import RotatingFileHandler
from pathlib import Path

# ---------------------------------------------------------------------------
# 1. Windows High-DPI Awareness MUST be set BEFORE importing GUI/screen libs
#    so UIAutomation rects, mss screenshots, and pyautogui clicks all use 1:1
#    physical screen pixels without 125%/150%/200% scaling drift.
# ---------------------------------------------------------------------------
if sys.platform == "win32":
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

import pyautogui

# Ensure unbuffered UTF-8 console output in VS Code / redirected Windows terminals
for _stream in (sys.stdout, sys.stderr):
    if isinstance(_stream, io.TextIOWrapper):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
        except Exception:
            pass

# PyAutoGUI Fail-Safe: slam mouse cursor to top-left corner (0, 0) to abort!
pyautogui.FAILSAFE = True
pyautogui.PAUSE = 0.05

# ---------------------------------------------------------------------------
# 2. Paths & Unified Logging
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"
OAUTH_STATE_FILE = BASE_DIR / ".oauth_state.json"
SCREENSHOT_DIR = BASE_DIR / ".screenshots"
LOG_FILE = BASE_DIR / "server.log"

CONSOLE_LOG_HANDLER = logging.StreamHandler(sys.stderr)
CONSOLE_LOG_HANDLER.setFormatter(
    logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
)
FILE_LOG_HANDLER = RotatingFileHandler(
    LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
)
FILE_LOG_HANDLER.setFormatter(
    logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
)
logging.basicConfig(
    level=logging.INFO,
    handlers=[CONSOLE_LOG_HANDLER, FILE_LOG_HANDLER],
    force=True,
)
logger = logging.getLogger("local-agent-mcp")


def configure_logging(debug_log: bool = False) -> None:
    """Tune third-party logger verbosity so console output stays clean and readable."""
    level = logging.DEBUG if debug_log else logging.INFO
    logging.getLogger().setLevel(level)
    logger.setLevel(level)

    sdk_level = logging.INFO if debug_log else logging.WARNING
    for noisy in (
        "mcp.server.streamable_http",
        "mcp.server.streamable_http_manager",
        "mcp.server.lowlevel.server",
        "uvicorn",
        "uvicorn.error",
        "uvicorn.asgi",
        "httpx",
        "httpcore",
    ):
        logging.getLogger(noisy).setLevel(sdk_level)

    uv_access = logging.getLogger("uvicorn.access")
    uv_access.handlers = []
    uv_access.propagate = False


# ---------------------------------------------------------------------------
# 3. Configuration & .env Loader (Auto-generates CSPRNG Auth Token on 1st run)
# ---------------------------------------------------------------------------
def load_or_init_env(env_path: Path) -> dict[str, str]:
    config: dict[str, str] = {}
    lines: list[str] = []
    if env_path.exists():
        raw_lines = env_path.read_text(encoding="utf-8-sig").splitlines()
        lines = list(raw_lines)
        for line in raw_lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            k, v = stripped.split("=", 1)
            config[k.strip()] = v.strip().strip('"').strip("'")

    for key in (
        "MCP_HOST",
        "MCP_PORT",
        "MCP_PUBLIC_URL",
        "MCP_ENDPOINT_PATH",
        "MCP_AUTH_TOKEN",
        "MCP_ALLOW_URL_TOKEN",
        "MCP_ALLOWED_REDIRECT_HOSTS",
        "MCP_ENABLE_PUBLIC_CLIENT",
        "MCP_CORS_ORIGINS",
        "MCP_DEFAULT_WORKDIR",
        "MCP_ALLOWED_ROOTS",
        "MCP_BLOCK_DANGEROUS_COMMANDS",
        "MCP_POWERSHELL_MODE",
        "MCP_STATELESS_HTTP",
        "MCP_SESSION_IDLE_TIMEOUT",
        "MCP_DEBUG_LOG",
    ):
        if key in os.environ and os.environ[key].strip():
            config[key] = os.environ[key].strip()

    token = config.get("MCP_AUTH_TOKEN", "AUTO")
    if not token or token.upper() == "AUTO":
        generated = secrets.token_urlsafe(32)
        config["MCP_AUTH_TOKEN"] = generated
        updated = False
        new_lines: list[str] = []
        for line in lines:
            if line.strip().startswith("MCP_AUTH_TOKEN="):
                new_lines.append(f"MCP_AUTH_TOKEN={generated}")
                updated = True
            else:
                new_lines.append(line)
        if not updated:
            new_lines.append(f"MCP_AUTH_TOKEN={generated}")
        env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        logger.info("Generated new 256-bit MCP_AUTH_TOKEN and saved to %s", env_path)

    return config


CFG = load_or_init_env(ENV_FILE)


# ---------------------------------------------------------------------------
# 4. Runtime State, Locks & Endpoint Constants
# ---------------------------------------------------------------------------
@dataclass
class CaptureViewport:
    left: int
    top: int
    width: int
    height: int
    label: str
    timestamp: float


DEFAULT_ALLOWED_REDIRECT_HOSTS = [
    "vertexaisearch.cloud.google.com",
    "gemini.google.com",
    "accounts.google.com",
    "oauth-redirect.googleusercontent.com",
    "oauth-redirect-sandbox.googleusercontent.com",
    "oauth-redirect-test.googleusercontent.com",
    "localhost",
    "127.0.0.1",
    "[::1]",
]


class RuntimeState:
    def __init__(self) -> None:
        default_wd = CFG.get("MCP_DEFAULT_WORKDIR", "").strip() or str(BASE_DIR)
        wd_path = Path(default_wd)
        self.workdir: Path = wd_path.resolve() if wd_path.exists() else BASE_DIR
        roots_raw = CFG.get("MCP_ALLOWED_ROOTS", "").strip()
        self.allowed_roots: list[Path] = [
            Path(p.strip()).resolve() for p in roots_raw.split(";") if p.strip()
        ]
        self.block_dangerous: bool = (
            CFG.get("MCP_BLOCK_DANGEROUS_COMMANDS", "true").lower() == "true"
        )
        ps_mode = CFG.get("MCP_POWERSHELL_MODE", "standard").strip().lower()
        self.powershell_mode: str = (
            ps_mode if ps_mode in ("standard", "restricted", "disabled") else "standard"
        )
        self.allow_url_token: bool = (
            CFG.get("MCP_ALLOW_URL_TOKEN", "false").strip().lower() == "true"
        )
        self.enable_public_client: bool = (
            CFG.get("MCP_ENABLE_PUBLIC_CLIENT", "false").strip().lower() == "true"
        )
        redir_raw = CFG.get("MCP_ALLOWED_REDIRECT_HOSTS", "").strip()
        if redir_raw:
            self.allowed_redirect_hosts: list[str] = [
                h.strip().lower() for h in re.split(r"[,;\s]+", redir_raw) if h.strip()
            ]
        else:
            self.allowed_redirect_hosts = list(DEFAULT_ALLOWED_REDIRECT_HOSTS)
        cors_raw = CFG.get("MCP_CORS_ORIGINS", "*").strip()
        if not cors_raw or cors_raw == "*":
            self.cors_origins: list[str] = ["*"]
        else:
            self.cors_origins = [
                o.strip().rstrip("/") for o in cors_raw.split(",") if o.strip()
            ]
        sw, sh = pyautogui.size()
        self.last_viewport = CaptureViewport(
            left=0,
            top=0,
            width=sw,
            height=sh,
            label="Primary Screen (Default)",
            timestamp=time.time(),
        )


STATE = RuntimeState()
STATE_LOCK = threading.RLock()
GUI_LOCK = threading.Lock()

SUPPORTED_OAUTH_SCOPES = ["mcp:tools", "mcp", "openid", "profile", "email", "offline_access"]
_PLACEHOLDER_ISSUER = CFG.get("MCP_PUBLIC_URL", "").strip().rstrip("/") or "http://127.0.0.1:18765"
_RAW_ENDPOINT_PATH = CFG.get("MCP_ENDPOINT_PATH", "/mcp").strip() or "/mcp"
MCP_ENDPOINT_PATH = "/" + _RAW_ENDPOINT_PATH.strip("/") if _RAW_ENDPOINT_PATH.strip("/") else "/mcp"


# ---------------------------------------------------------------------------
# 5. Security, Process & Encoding Helpers
# ---------------------------------------------------------------------------
def _mask_secret(secret: str) -> str:
    s = secret.strip()
    if len(s) <= 8:
        return "****"
    return f"{s[:4]}****{s[-4:]}"


def _is_current_process_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


SENSITIVE_SERVER_FILENAMES = frozenset(
    {".env", ".oauth_state.json", "server.out.log", "server.err.log", "server.log"}
)
SENSITIVE_SERVER_FILES = frozenset(
    p.resolve()
    for p in (
        ENV_FILE,
        OAUTH_STATE_FILE,
        BASE_DIR / "server.out.log",
        BASE_DIR / "server.err.log",
        BASE_DIR / "server.log",
    )
)


def is_sensitive_server_file(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    if resolved in SENSITIVE_SERVER_FILES:
        return True
    name_low = resolved.name.lower()
    if resolved.parent == BASE_DIR.resolve():
        if name_low in SENSITIVE_SERVER_FILENAMES:
            return True
        if name_low.startswith("server.log.") or name_low.startswith(".oauth_state.json."):
            return True
    return False


DANGEROUS_PATTERNS = [
    # Disk & filesystem wipe / power
    re.compile(r"\bformat-volume\b", re.IGNORECASE),
    re.compile(r"\bformat\s+[a-z]:", re.IGNORECASE),
    re.compile(r"\bdiskpart\b", re.IGNORECASE),
    re.compile(r"\bcipher\s+/w\b", re.IGNORECASE),
    re.compile(
        r"\b(?:rm|del|erase|rd|rmdir|remove-item)\b.*(?:\s+[a-z]:\\(?:\s|$|\*)|/\s*s\s*/\s*q\s+[a-z]:\\)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:rm|del|erase|rd|rmdir|remove-item)\b.*(?:c:\\windows|c:\\program\s*files(?:\s*\(x86\))?|c:\\users|\$env:(?:windir|systemroot|userprofile))",
        re.IGNORECASE,
    ),
    re.compile(r"\bstop-computer\b|\brestart-computer\b|\bshutdown(?:\.exe)?\s+/[sr]", re.IGNORECASE),
    # Obfuscation & dynamic code execution
    re.compile(
        r"(?:^|[\s;|&])-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?:\s|$)",
        re.IGNORECASE,
    ),
    re.compile(r"\binvoke-expression\b|\biex\b", re.IGNORECASE),
    re.compile(r"\bfrombase64string\b", re.IGNORECASE),
    re.compile(r"\bdownloadstring\b|\bdownloadfile\b", re.IGNORECASE),
    re.compile(
        r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget)\b.*\|\s*(?:iex|invoke-expression|powershell|pwsh|sh|bash)\b",
        re.IGNORECASE,
    ),
    # Destructive Windows system operations
    re.compile(r"\bbcdedit(?:\.exe)?\b", re.IGNORECASE),
    re.compile(r"\bvssadmin(?:\.exe)?\s+delete\b", re.IGNORECASE),
    re.compile(r"\bwbadmin(?:\.exe)?\s+delete\b", re.IGNORECASE),
    re.compile(r"\breg(?:\.exe)?\s+delete\s+hk(?:lm|cu|cr|u|cc)\b", re.IGNORECASE),
    re.compile(r"\btakeown(?:\.exe)?\b", re.IGNORECASE),
    re.compile(r"\bicacls(?:\.exe)?\b.*(?:\\windows\b|\\system32\b|\bwindows\\|\bsystem32\\)", re.IGNORECASE),
]

RESTRICTED_PS_PATTERNS = [
    re.compile(
        r"\b(?:invoke-webrequest|invoke-restmethod|iwr|irm|curl|wget|start-process|saps|webclient)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:cmd|powershell|pwsh)(?:\.exe)?\s+/[ck]\b", re.IGNORECASE),
]

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache"}
MAX_READ_FILE_BYTES = 5 * 1024 * 1024


def _normalize_ps_command(command: str) -> str:
    no_bt = command.replace("`", "")
    return re.sub(r"\s+", " ", no_bt).strip()


def _check_ps_command_safety(command: str, work_dir: Path) -> str | None:
    norm = _normalize_ps_command(command)
    norm_low = norm.lower().replace("/", "\\")

    base_low = str(BASE_DIR.resolve()).lower().replace("/", "\\")
    base_name_low = BASE_DIR.name.lower()
    if ".oauth_state.json" in norm_low:
        return "command references protected MCP server file '.oauth_state.json'"
    for fname in SENSITIVE_SERVER_FILENAMES:
        if f"{base_low}\\{fname}" in norm_low or f"{base_name_low}\\{fname}" in norm_low:
            return f"command references protected MCP server file '{fname}'"
    try:
        wd_res = work_dir.resolve()
        in_server_dir = wd_res == BASE_DIR.resolve() or BASE_DIR.resolve() in wd_res.parents
    except OSError:
        in_server_dir = False
    if in_server_dir:
        for fname in SENSITIVE_SERVER_FILENAMES:
            if re.search(rf"(?<![\w.-])(?:\.\\)?{re.escape(fname)}(?![\w.-])", norm_low):
                return f"command references protected MCP server file '{fname}' inside server directory"

    if STATE.block_dangerous or STATE.powershell_mode == "restricted":
        for pat in DANGEROUS_PATTERNS:
            if pat.search(norm) or pat.search(command):
                return f"command matched high-risk pattern '{pat.pattern}'"

    if STATE.powershell_mode == "restricted":
        for pat in RESTRICTED_PS_PATTERNS:
            if pat.search(norm) or pat.search(command):
                return f"command blocked in MCP_POWERSHELL_MODE=restricted ('{pat.pattern}')"

    return None


def _kill_process_tree(pid: int) -> None:
    try:
        subprocess.run(
            ["taskkill.exe", "/PID", str(pid), "/T", "/F"],
            capture_output=True,
            timeout=5,
        )
    except Exception as exc:
        logger.warning("Failed to terminate process tree PID=%s: %s", pid, exc)


def resolve_safe_path(raw_path: str) -> Path:
    p = Path(raw_path)
    if not p.is_absolute():
        with STATE_LOCK:
            base_wd = STATE.workdir
        p = base_wd / p
    resolved = p.resolve()
    if is_sensitive_server_file(resolved):
        raise PermissionError(
            f"Access denied: '{resolved.name}' is a protected MCP server credential or log file."
        )
    if STATE.allowed_roots:
        allowed = any(
            resolved == root or root in resolved.parents
            for root in STATE.allowed_roots
        )
        if not allowed:
            roots_str = ", ".join(str(r) for r in STATE.allowed_roots)
            raise PermissionError(
                f"Access denied: '{resolved}' is outside MCP_ALLOWED_ROOTS ({roots_str})."
            )
    return resolved


def decode_bytes_smart(raw: bytes) -> tuple[str, str]:
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw.decode("utf-8-sig"), "utf-8-sig"
        except UnicodeDecodeError:
            pass
    elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16"), "utf-16"
        except UnicodeDecodeError:
            pass
    for enc in ("utf-8", "gb18030", "utf-16"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8-replace"


def read_text_smart(path: Path) -> tuple[str, str]:
    return decode_bytes_smart(path.read_bytes())


def format_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} TB"


def truncate_output(text: str, limit: int = 30000) -> str:
    if len(text) <= limit:
        return text
    half = limit // 2
    omitted = len(text) - limit
    return (
        f"{text[:half]}\n\n"
        f"... [TRUNCATED {omitted} CHARACTERS] ...\n\n"
        f"{text[-half:]}"
    )
