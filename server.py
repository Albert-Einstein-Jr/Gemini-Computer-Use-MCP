"""
Local Agent MCP Server (Fused 3-Layer Architecture + Full MCP OAuth 2.1 Server)
================================================================================
Entrypoint & module assembly:
- `config.py`    : DPI awareness, logging, `.env` loader, RuntimeState/locks, path & command security
- `auth.py`      : Standard OAuth 2.1 + PKCE + DCR provider, consent UI, tunnel & access-log middleware
- `tools_cli.py` : Tier 1 CLI, background process manager, and structured file/search tools
- `tools_gui.py` : Tier 2 UI Automation + UIPI diagnostics and Tier 3 visual screenshot fallback
"""

from __future__ import annotations

import argparse
import asyncio
import signal
import socket
import sys
from pathlib import Path
from types import FrameType
from typing import Any

# Ensure sibling modules resolve cleanly even when launched from another CWD (e.g. stdio mode)
_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

# IMPORTANT: import `config` FIRST so Windows High-DPI awareness is configured before GUI imports
import config  # noqa: E402
from config import (  # noqa: E402
    BASE_DIR,
    CFG,
    CaptureViewport,
    GUI_LOCK,
    MCP_ENDPOINT_PATH,
    STATE,
    STATE_LOCK,
    SUPPORTED_OAUTH_SCOPES,
    _PLACEHOLDER_ISSUER,
    _mask_secret,
    configure_logging,
    logger,
)

import uvicorn  # noqa: E402
from mcp.server.auth.settings import (  # noqa: E402
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.transport_security import TransportSecuritySettings  # noqa: E402
from pydantic import AnyHttpUrl  # noqa: E402

import auth  # noqa: E402
from auth import (  # noqa: E402
    CompactAccessLogMiddleware,
    DynamicOAuthTunnelMiddleware,
    LocalOAuthProvider,
    MAX_OAUTH_CLIENTS,
    OAUTH_PROVIDER,
    register_auth_routes,
)
import tools_cli  # noqa: E402
from tools_cli import (  # noqa: E402
    BG_MANAGER,
    edit_file,
    get_background_process_output,
    get_environment_info,
    grep_search,
    list_background_processes,
    list_directory,
    read_file,
    register_cli_tools,
    run_powershell,
    set_working_directory,
    start_background_process,
    stop_background_process,
    write_file,
)
import tools_gui  # noqa: E402
from tools_gui import (  # noqa: E402
    inspect_ui_tree,
    list_windows,
    read_image,
    register_gui_tools,
    screenshot_fallback,
    ui_interact,
)

# ---------------------------------------------------------------------------
# MCP Server Assembly
# ---------------------------------------------------------------------------
SERVER_INSTRUCTIONS = """
You are connected to a Windows Local Agent MCP Server with a strict 3-Tier Execution Hierarchy:

1. TIER 1 -- CLI & Structured File Tools (ALWAYS PREFER FIRST, ~85% of tasks):
   - Use `read_file`, `write_file`, `edit_file`, `list_directory`, and `grep_search` for code, config, and file operations (never use shell redirection to edit code files).
   - Use `run_powershell` for short/synchronous terminal commands, Git, process/system management, network checks, Office COM automation, and script execution.
   - Use `start_background_process`, `get_background_process_output`, `stop_background_process`, and `list_background_processes` for long-running servers/watchers (`vite`, `uvicorn`, `npm run dev`, `tsc --watch`).

2. TIER 2 -- Zero-Vision Windows UI Automation (USE FOR DESKTOP GUI APPS, ~10% of tasks):
   - When controlling native Windows GUI apps that have no CLI, DO NOT take a screenshot first!
   - Instead, call `list_windows` and `inspect_ui_tree` to read the pure-text Windows Accessibility Control Tree, then act deterministically via `ui_interact` (`click_control`, `set_text`, `hotkey`, `activate_window`, `hover`, `drag`, `wait_for_control`).

3. TIER 3 -- Visual Screenshot Fallback & Image Reading (LAST RESORT ONLY, ~5% of tasks):
   - ONLY call `screenshot_fallback` when Tier 1 and Tier 2 cannot access the UI (e.g., custom-drawn DirectX/OpenGL/Canvas apps, games, image/chart inspection, or when `inspect_ui_tree` returns an empty shell).
   - Use `read_image` (not `read_file`) to inspect local image files (PNG/JPEG/WEBP/BMP/GIF). Both `screenshot_fallback` and `read_image` default to `return_mode='resource'` (`EmbeddedResource` blob, compatible with Gemini Web) and also support `'resource_only'`, `'image'`, `'image_only'`, and `'data_uri'`.
   - After inspecting `screenshot_fallback`, use `0~1000` normalized coordinates (`norm_x`, `norm_y`) with `ui_interact(action="click_norm", norm_x=..., norm_y=...)`.
""".strip()

mcp = MCPServer(
    name="local-agent-mcp",
    title="Windows CLI-First + UI Tree + Visual Fallback Agent Server",
    instructions=SERVER_INSTRUCTIONS,
    version="1.2.0",
    auth_server_provider=OAUTH_PROVIDER,
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(_PLACEHOLDER_ISSUER),
        resource_server_url=AnyHttpUrl(f"{_PLACEHOLDER_ISSUER}{MCP_ENDPOINT_PATH}"),
        client_registration_options=ClientRegistrationOptions(
            enabled=True,
            valid_scopes=None,
            default_scopes=SUPPORTED_OAUTH_SCOPES,
        ),
        revocation_options=RevocationOptions(enabled=True),
        required_scopes=[],
        scopes_supported=["mcp:tools"],
        validate_token_resource=False,
    ),
)

register_auth_routes(mcp)
register_cli_tools(mcp)
register_gui_tools(mcp)


# ---------------------------------------------------------------------------
# Graceful Uvicorn Server & HTTP App Factory
# ---------------------------------------------------------------------------
class GracefulMCPServer(uvicorn.Server):
    """Uvicorn server that cleanly closes background jobs & MCP SSE streams on Ctrl+C."""

    def handle_exit(self, sig: int, frame: FrameType | None) -> None:
        if self.should_exit and sig == signal.SIGINT:
            if not self.force_exit:
                logger.info("Force quitting...")
            self.force_exit = True
        else:
            if not self.should_exit:
                if sig == signal.SIGINT:
                    sig_name = "Ctrl+C"
                elif sig == getattr(signal, "SIGBREAK", -1):
                    sig_name = "Ctrl+Break"
                elif sig == signal.SIGTERM:
                    sig_name = "SIGTERM"
                else:
                    sig_name = f"signal {sig}"
                logger.info("Stopping server (%s)...", sig_name)
            self.should_exit = True

    async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
        BG_MANAGER.stop_all()
        lowlevel = getattr(mcp, "_lowlevel_server", None)
        mgr = getattr(lowlevel, "_session_manager", None) if lowlevel is not None else None
        instances = getattr(mgr, "_server_instances", None) if mgr is not None else None
        if isinstance(instances, dict):
            for transport in list(instances.values()):
                try:
                    await transport.terminate()
                except Exception:
                    pass
        elif lowlevel is None or mgr is None:
            logger.warning(
                "MCP SDK internal session manager attribute not found; skipping proactive SSE stream termination."
            )
        await super().shutdown(sockets=sockets)


def build_http_app(require_auth: bool = True, debug_log: bool = False) -> Any:
    host = CFG.get("MCP_HOST", "127.0.0.1")
    stateless = CFG.get("MCP_STATELESS_HTTP", "false").lower() == "true"
    idle_raw = CFG.get("MCP_SESSION_IDLE_TIMEOUT", "86400").strip()
    idle_timeout: float | None = float(idle_raw) if idle_raw else 86400.0

    if not require_auth:
        if hasattr(mcp, "settings") and hasattr(mcp.settings, "auth"):
            mcp.settings.auth = None
        else:
            logger.warning("MCP SDK attribute 'settings.auth' not found when disabling auth.")
        for attr in ("_auth_server_provider", "_token_verifier"):
            if hasattr(mcp, attr):
                setattr(mcp, attr, None)
            else:
                logger.warning("MCP SDK internal attribute '%s' not found when disabling auth.", attr)

    transport_sec = TransportSecuritySettings(enable_dns_rebinding_protection=not require_auth)
    inner_app = mcp.streamable_http_app(
        streamable_http_path=MCP_ENDPOINT_PATH,
        stateless_http=stateless,
        session_idle_timeout=idle_timeout,
        transport_security=transport_sec,
        host=host,
    )
    if not require_auth:
        return CompactAccessLogMiddleware(inner_app, debug_log=debug_log)

    return CompactAccessLogMiddleware(
        DynamicOAuthTunnelMiddleware(
            app=inner_app,
            master_secret=CFG["MCP_AUTH_TOKEN"],
            configured_public_url=CFG.get("MCP_PUBLIC_URL", ""),
            allow_url_token=STATE.allow_url_token,
            cors_origins=STATE.cors_origins,
        ),
        debug_log=debug_log,
        redact_secret=CFG["MCP_AUTH_TOKEN"],
    )


# ---------------------------------------------------------------------------
# CLI Entrypoint (Streamable HTTP + OAuth 2.1 / stdio)
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="Local Agent Fused 3-Layer MCP Server (OAuth 2.1)")
    parser.add_argument(
        "--transport",
        choices=["streamable-http", "stdio"],
        default="streamable-http",
        help="Transport protocol (default: streamable-http)",
    )
    parser.add_argument("--host", default=CFG.get("MCP_HOST", "127.0.0.1"), help="Bind host")
    parser.add_argument("--port", type=int, default=int(CFG.get("MCP_PORT", "18765")), help="Bind port")
    parser.add_argument(
        "--no-auth",
        action="store_true",
        help="Disable HTTP authentication (NEVER use when exposed to a public tunnel!)",
    )
    parser.add_argument(
        "--debug-log",
        action="store_true",
        help="Enable verbose HTTP header and MCP SDK debug logging",
    )
    parser.add_argument(
        "--show-token",
        action="store_true",
        help="Print full MCP_AUTH_TOKEN on startup (foreground interactive terminal only)",
    )
    args = parser.parse_args()

    debug_log = args.debug_log or CFG.get("MCP_DEBUG_LOG", "false").lower() == "true"
    configure_logging(debug_log=debug_log)

    if args.transport == "stdio":
        try:
            mcp.run(transport="stdio")
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            BG_MANAGER.stop_all()
        return

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as test_sock:
        try:
            test_sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        except Exception:
            pass
        try:
            test_sock.bind((args.host, args.port))
        except OSError as exc:
            print(
                f"[ERROR] Port {args.host}:{args.port} is already in use ({exc.errno}).\n"
                f"Change MCP_PORT in .env or pass --port <PORT>.",
                file=sys.stderr,
                flush=True,
            )
            sys.exit(1)

    token = CFG["MCP_AUTH_TOKEN"]
    configured_pub_url = CFG.get("MCP_PUBLIC_URL", "").strip()
    pub_url = configured_pub_url or "https://<YOUR-TUNNEL-DOMAIN>"
    require_auth = not args.no_auth
    show_full_token = bool(args.show_token and sys.stdout.isatty())
    display_token = token if show_full_token else f"{_mask_secret(token)}  (check local .env)"
    app = build_http_app(require_auth=require_auth, debug_log=debug_log)

    print("=" * 76, flush=True)
    print(" Local Agent Fused MCP Server (OAuth 2.1 + PKCE + DCR Enabled)", flush=True)
    print("=" * 76, flush=True)
    print(f" Local Bind       : http://{args.host}:{args.port}{MCP_ENDPOINT_PATH}", flush=True)
    print(f" Health Check     : http://{args.host}:{args.port}/health", flush=True)
    print(f" Default Workdir  : {STATE.workdir}", flush=True)
    print(f" PowerShell Mode  : {STATE.powershell_mode}", flush=True)
    if not STATE.allowed_roots:
        print(" [WARNING] MCP_ALLOWED_ROOTS is empty! Configure it in .env to restrict filesystem scope.", flush=True)
    if not configured_pub_url and args.host not in ("127.0.0.1", "localhost", "::1"):
        print(" [WARNING] Binding non-loopback host without MCP_PUBLIC_URL! Pin MCP_PUBLIC_URL in .env.", flush=True)
    if require_auth:
        print(f" MCP_AUTH_TOKEN   : {display_token}", flush=True)
        if args.show_token and not show_full_token:
            print("                    (full token suppressed because stdout is redirected)", flush=True)
        print("-" * 76, flush=True)
        print(" [Gemini Web Standard OAuth 2.1 Connection]", flush=True)
        print(f" - MCP Server URL : {pub_url}{MCP_ENDPOINT_PATH}", flush=True)
        print(" - Auth Flow      : Standard OAuth 2.1 (Auto-Discovery + DCR enabled)", flush=True)
        print(" - Browser Login  : Enter MCP_AUTH_TOKEN from local .env when consent window opens", flush=True)
        print(" - Optional Static Credentials (ONLY if UI asks for Client ID / Secret):", flush=True)
        print("     Client ID    : gemini-web", flush=True)
        print(
            f"     Client Secret: {token if show_full_token else '<MCP_AUTH_TOKEN from local .env>'}",
            flush=True,
        )
    else:
        print(" [WARNING] HTTP Authentication is DISABLED (--no-auth)!", flush=True)
    print("=" * 76, flush=True)

    if not STATE.allowed_roots:
        logger.warning(
            "MCP_ALLOWED_ROOTS is empty; file tools are unrestricted (server credential files remain protected). "
            "Set MCP_ALLOWED_ROOTS in .env to restrict scope."
        )
    if not configured_pub_url and args.host not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(
            "Listening on non-loopback host %s without MCP_PUBLIC_URL; set MCP_PUBLIC_URL in .env to prevent Host header spoofing.",
            args.host,
        )

    uv_config = uvicorn.Config(
        app,
        host=args.host,
        port=args.port,
        log_config=None,
        access_log=False,
        log_level="info" if debug_log else "warning",
        timeout_graceful_shutdown=3,
    )
    logger.info(
        "Server ready on http://%s:%s%s (auth=%s, Press Ctrl+C to stop)",
        args.host,
        args.port,
        MCP_ENDPOINT_PATH,
        "oauth2.1" if require_auth else "DISABLED",
    )
    try:
        GracefulMCPServer(uv_config).run()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        BG_MANAGER.stop_all()
        logger.info("Server stopped.")


__all__ = [
    "BASE_DIR",
    "BG_MANAGER",
    "CFG",
    "CaptureViewport",
    "CompactAccessLogMiddleware",
    "DynamicOAuthTunnelMiddleware",
    "GUI_LOCK",
    "GracefulMCPServer",
    "LocalOAuthProvider",
    "MAX_OAUTH_CLIENTS",
    "MCP_ENDPOINT_PATH",
    "OAUTH_PROVIDER",
    "STATE",
    "STATE_LOCK",
    "auth",
    "build_http_app",
    "config",
    "edit_file",
    "get_background_process_output",
    "get_environment_info",
    "grep_search",
    "inspect_ui_tree",
    "list_background_processes",
    "list_directory",
    "list_windows",
    "main",
    "mcp",
    "read_file",
    "read_image",
    "run_powershell",
    "screenshot_fallback",
    "set_working_directory",
    "start_background_process",
    "stop_background_process",
    "tools_cli",
    "tools_gui",
    "ui_interact",
    "write_file",
]


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
    except SystemExit:
        raise
    except Exception as exc:
        logger.exception("Fatal server error")
        print(f"\n[ERROR] Server exited unexpectedly: {exc}", file=sys.stderr, flush=True)
        sys.exit(1)
