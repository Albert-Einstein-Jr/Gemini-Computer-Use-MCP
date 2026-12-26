"""
OAuth 2.1 + PKCE + Dynamic Client Registration (DCR) provider, browser consent UI,
dynamic tunnel discovery middleware, and compact access-logging middleware.
"""

from __future__ import annotations

import asyncio
import hmac
import html
import json
import os
import re
import secrets
import threading
import time
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    construct_redirect_uri,
)
from mcp.server.mcpserver import MCPServer
from mcp.shared.auth import InvalidRedirectUriError, OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from config import (
    CFG,
    MCP_ENDPOINT_PATH,
    OAUTH_STATE_FILE,
    STATE,
    STATE_LOCK,
    SUPPORTED_OAUTH_SCOPES,
    logger,
)

# Per-request context variables for dynamic tunnel URL & auth method detection
CURRENT_PUBLIC_BASE: ContextVar[str] = ContextVar("CURRENT_PUBLIC_BASE", default="http://127.0.0.1:18765")
CURRENT_AUTH_HEADER: ContextVar[str] = ContextVar("CURRENT_AUTH_HEADER", default="")

MAX_OAUTH_CLIENTS = 50
MAX_PENDING_AUTH = 100
MAX_CONSENT_ATTEMPTS = 5


def _normalize_host_entry(host: str) -> str:
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        return h[1:-1]
    return h


def _is_allowed_redirect_uri(
    redirect_uri: AnyUrl | str,
    allowed_hosts: list[str] | None = None,
) -> bool:
    parsed = urlparse(str(redirect_uri))
    scheme = (parsed.scheme or "").lower()
    hostname = _normalize_host_entry(parsed.hostname or "")
    if not hostname:
        return False

    is_loopback = hostname in ("localhost", "127.0.0.1", "::1")
    if scheme == "http":
        if not is_loopback:
            return False
    elif scheme != "https":
        return False

    whitelist = allowed_hosts if allowed_hosts is not None else STATE.allowed_redirect_hosts
    for raw_entry in whitelist:
        entry = _normalize_host_entry(raw_entry)
        if not entry:
            continue
        if entry.startswith("."):
            bare = entry[1:]
            if hostname == bare or hostname.endswith(entry):
                return True
        elif hostname == entry:
            return True
    return False


# ---------------------------------------------------------------------------
# OAuth 2.1 Provider (PKCE + DCR + Atomic State Persistence)
# ---------------------------------------------------------------------------
class FlexibleOAuthClient(OAuthClientInformationFull):
    """
    OAuth client model that:
    - Accepts any requested OAuth scope subset without rejecting unknown Google scopes
    - Validates redirect URIs strictly against `MCP_ALLOWED_REDIRECT_HOSTS` (no open redirect).
    """

    use_host_whitelist: bool = False

    def validate_scope(self, requested_scope: str | None) -> list[str] | None:
        if not requested_scope or not requested_scope.strip():
            return ["mcp:tools"]
        return [s for s in requested_scope.split() if s]

    def validate_redirect_uri(self, redirect_uri: AnyUrl | None) -> AnyUrl:
        if self.use_host_whitelist and redirect_uri is not None:
            if _is_allowed_redirect_uri(redirect_uri):
                return redirect_uri
            raise InvalidRedirectUriError(
                f"Redirect URI '{redirect_uri}' is not in MCP_ALLOWED_REDIRECT_HOSTS."
            )
        validated = super().validate_redirect_uri(redirect_uri)
        if not _is_allowed_redirect_uri(validated):
            raise InvalidRedirectUriError(
                f"Redirect URI '{validated}' is not in MCP_ALLOWED_REDIRECT_HOSTS."
            )
        return validated


@dataclass
class PendingAuthSession:
    req_id: str
    client_id: str
    client_name: str
    params: AuthorizationParams
    created_at: float
    csrf_token: str = ""
    attempts: int = 0


class LocalOAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    """
    Self-contained OAuth 2.1 Authorization Server + Token Verifier.
    Persists DCR clients, access tokens, and refresh tokens atomically to `.oauth_state.json`
    so restarting the local server does not break Gemini Web's existing session.
    """

    def __init__(self, master_secret: str, state_file: Path) -> None:
        self.master_secret = master_secret
        self.state_file = state_file
        self._state_lock = threading.RLock()
        self.clients: dict[str, dict[str, Any]] = {}
        self.access_tokens: dict[str, AccessToken] = {}
        self.refresh_tokens: dict[str, RefreshToken] = {}
        self.auth_codes: dict[str, AuthorizationCode] = {}
        self.pending_auth: dict[str, PendingAuthSession] = {}
        self._load_state()

    def _load_state(self) -> None:
        with self._state_lock:
            if not self.state_file.exists():
                return
            try:
                data = json.loads(self.state_file.read_text(encoding="utf-8"))
                self.clients = data.get("clients", {})
                now = int(time.time())
                for tok, raw in data.get("access_tokens", {}).items():
                    at = AccessToken.model_validate(raw)
                    if at.expires_at is None or at.expires_at > now:
                        self.access_tokens[tok] = at
                for rtok, raw in data.get("refresh_tokens", {}).items():
                    rt = RefreshToken.model_validate(raw)
                    if rt.expires_at is None or rt.expires_at > now:
                        self.refresh_tokens[rtok] = rt
            except Exception as exc:
                logger.warning("Could not load .oauth_state.json (%s); starting fresh.", exc)

    def _save_state(self) -> None:
        with self._state_lock:
            tmp_path: Path | None = None
            try:
                now = int(time.time())
                payload = {
                    "clients": dict(self.clients),
                    "access_tokens": {
                        k: v.model_dump(mode="json")
                        for k, v in list(self.access_tokens.items())
                        if v.expires_at is None or v.expires_at > now
                    },
                    "refresh_tokens": {
                        k: v.model_dump(mode="json")
                        for k, v in list(self.refresh_tokens.items())
                        if v.expires_at is None or v.expires_at > now
                    },
                }
                serialized = json.dumps(payload, indent=2)
                self.state_file.parent.mkdir(parents=True, exist_ok=True)
                tmp_name = f"{self.state_file.name}.tmp.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}"
                tmp_path = self.state_file.parent / tmp_name
                with tmp_path.open("w", encoding="utf-8", newline="\n") as f:
                    f.write(serialized)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, self.state_file)
                tmp_path = None
            except Exception as exc:
                logger.warning("Failed to persist .oauth_state.json: %s", exc)
            finally:
                if tmp_path is not None:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass

    def verify_master_secret(self, candidate: str) -> bool:
        if not candidate or not self.master_secret:
            return False
        return hmac.compare_digest(candidate.strip().encode("utf-8"), self.master_secret.encode("utf-8"))

    def _prune_expired_auth_codes(self) -> None:
        now = time.time()
        expired = [k for k, v in self.auth_codes.items() if v.expires_at < now]
        for k in expired:
            self.auth_codes.pop(k, None)

    def _active_client_ids(self) -> set[str]:
        now = int(time.time())
        active: set[str] = set()
        for at in self.access_tokens.values():
            if at.expires_at is None or at.expires_at > now:
                active.add(at.client_id)
        for rt in self.refresh_tokens.values():
            if rt.expires_at is None or rt.expires_at > now:
                active.add(rt.client_id)
        return active

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        if client_id == "gemini-web":
            auth_hdr = CURRENT_AUTH_HEADER.get("")
            auth_method = (
                "client_secret_basic"
                if auth_hdr.startswith("Basic ")
                else "client_secret_post"
            )
            return FlexibleOAuthClient(
                client_id="gemini-web",
                client_secret=self.master_secret,
                client_name="Gemini Web (Pre-registered)",
                redirect_uris=[AnyUrl("https://vertexaisearch.cloud.google.com/oauth-redirect")],
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"],
                token_endpoint_auth_method=auth_method,
                scope=" ".join(SUPPORTED_OAUTH_SCOPES),
                use_host_whitelist=True,
            )

        if client_id == "gemini-public" and STATE.enable_public_client:
            return FlexibleOAuthClient(
                client_id="gemini-public",
                client_secret=None,
                client_name="Gemini Public PKCE Client",
                redirect_uris=[AnyUrl("https://vertexaisearch.cloud.google.com/oauth-redirect")],
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"],
                token_endpoint_auth_method="none",
                scope=" ".join(SUPPORTED_OAUTH_SCOPES),
                use_host_whitelist=True,
            )

        with self._state_lock:
            raw = self.clients.get(client_id)
        if not raw:
            return None
        patched = dict(raw)
        grants = list(patched.get("grant_types") or ["authorization_code"])
        if "refresh_token" not in grants:
            grants.append("refresh_token")
        patched["grant_types"] = grants
        return FlexibleOAuthClient.model_validate(patched)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        for uri in client_info.redirect_uris or []:
            if not _is_allowed_redirect_uri(uri):
                raise RegistrationError(
                    error="invalid_redirect_uri",
                    error_description=(
                        f"Redirect URI '{uri}' is not allowed by MCP_ALLOWED_REDIRECT_HOSTS."
                    ),
                )

        with self._state_lock:
            if (
                client_info.client_id
                and client_info.client_id not in self.clients
                and len(self.clients) >= MAX_OAUTH_CLIENTS
            ):
                active_ids = self._active_client_ids()
                inactive_ids = [cid for cid in self.clients if cid not in active_ids]
                if inactive_ids:
                    inactive_ids.sort(
                        key=lambda cid: int(self.clients[cid].get("client_id_issued_at") or 0)
                    )
                    evicted = inactive_ids[0]
                    self.clients.pop(evicted, None)
                    logger.info("Evicted oldest inactive OAuth client %s to stay within limit", evicted)
                else:
                    raise RegistrationError(
                        error="invalid_client_metadata",
                        error_description=(
                            f"Maximum number of registered OAuth clients ({MAX_OAUTH_CLIENTS}) reached."
                        ),
                    )

            dump = client_info.model_dump(mode="json")
            grants = list(dump.get("grant_types") or ["authorization_code"])
            if "refresh_token" not in grants:
                grants.append("refresh_token")
            dump["grant_types"] = grants
            if not dump.get("scope"):
                dump["scope"] = " ".join(SUPPORTED_OAUTH_SCOPES)
            if client_info.client_id:
                self.clients[client_info.client_id] = dump
                self._save_state()
                logger.info(
                    "OAuth DCR registered: client_id=%s name=%s (%d redirect URIs)",
                    client_info.client_id,
                    client_info.client_name,
                    len(client_info.redirect_uris or []),
                )

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        now = time.time()
        expired = [k for k, v in self.pending_auth.items() if now - v.created_at > 600]
        for k in expired:
            self.pending_auth.pop(k, None)
        self._prune_expired_auth_codes()

        if len(self.pending_auth) >= MAX_PENDING_AUTH:
            raise AuthorizeError(
                error="temporarily_unavailable",
                error_description="Too many pending authorization requests. Please try again later.",
            )

        req_id = secrets.token_urlsafe(24)
        self.pending_auth[req_id] = PendingAuthSession(
            req_id=req_id,
            client_id=client.client_id or "unknown",
            client_name=client.client_name or client.client_id or "Remote MCP Client",
            params=params,
            created_at=now,
            csrf_token=secrets.token_urlsafe(32),
            attempts=0,
        )
        base = CURRENT_PUBLIC_BASE.get("http://127.0.0.1:18765").rstrip("/")
        return f"{base}/oauth/consent?req={req_id}"

    def issue_authorization_code(self, session: PendingAuthSession) -> str:
        self._prune_expired_auth_codes()
        code = secrets.token_urlsafe(32)
        scopes = session.params.scopes or ["mcp:tools"]
        self.auth_codes[code] = AuthorizationCode(
            code=code,
            scopes=scopes,
            expires_at=time.time() + 300.0,
            client_id=session.client_id,
            code_challenge=session.params.code_challenge,
            redirect_uri=session.params.redirect_uri,
            redirect_uri_provided_explicitly=session.params.redirect_uri_provided_explicitly,
            resource=session.params.resource,
            subject="local-owner",
        )
        return code

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        self._prune_expired_auth_codes()
        ac = self.auth_codes.get(authorization_code)
        if not ac or ac.client_id != client.client_id:
            return None
        if ac.expires_at < time.time():
            self.auth_codes.pop(authorization_code, None)
            return None
        return ac

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        self.auth_codes.pop(authorization_code.code, None)
        return self._mint_token_pair(
            client_id=client.client_id or authorization_code.client_id,
            scopes=authorization_code.scopes or ["mcp:tools"],
            resource=authorization_code.resource,
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        with self._state_lock:
            rt = self.refresh_tokens.get(refresh_token)
            if not rt or rt.client_id != client.client_id:
                return None
            if rt.expires_at is not None and rt.expires_at < int(time.time()):
                self.refresh_tokens.pop(refresh_token, None)
                self._save_state()
                return None
            return rt

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        with self._state_lock:
            self.refresh_tokens.pop(refresh_token.token, None)
            return self._mint_token_pair(
                client_id=client.client_id or refresh_token.client_id,
                scopes=scopes or refresh_token.scopes or ["mcp:tools"],
                resource=refresh_token.resource,
            )

    def _mint_token_pair(
        self,
        client_id: str,
        scopes: list[str],
        resource: str | None,
    ) -> OAuthToken:
        now = int(time.time())
        access_ttl = 30 * 24 * 3600  # 30 days
        refresh_ttl = 90 * 24 * 3600  # 90 days
        access_str = secrets.token_urlsafe(36)
        refresh_str = secrets.token_urlsafe(36)

        with self._state_lock:
            self.access_tokens[access_str] = AccessToken(
                token=access_str,
                client_id=client_id,
                scopes=scopes,
                expires_at=now + access_ttl,
                resource=resource,
                subject="local-owner",
            )
            self.refresh_tokens[refresh_str] = RefreshToken(
                token=refresh_str,
                client_id=client_id,
                scopes=scopes,
                expires_at=now + refresh_ttl,
                resource=resource,
                subject="local-owner",
            )
            self._save_state()
        logger.info("Issued OAuth 2.1 access + refresh tokens for client_id=%s", client_id)
        return OAuthToken(
            access_token=access_str,
            token_type="Bearer",
            expires_in=access_ttl,
            scope=" ".join(scopes),
            refresh_token=refresh_str,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        if self.verify_master_secret(token):
            return AccessToken(
                token=token,
                client_id="master-token",
                scopes=SUPPORTED_OAUTH_SCOPES,
                expires_at=None,
                subject="local-owner",
            )

        with self._state_lock:
            at = self.access_tokens.get(token)
            if not at:
                return None
            if at.expires_at is not None and at.expires_at < int(time.time()):
                self.access_tokens.pop(token, None)
                self._save_state()
                return None
            return at

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        with self._state_lock:
            self.access_tokens.pop(token.token, None)
            self.refresh_tokens.pop(token.token, None)
            self._save_state()


OAUTH_PROVIDER = LocalOAuthProvider(
    master_secret=CFG["MCP_AUTH_TOKEN"],
    state_file=OAUTH_STATE_FILE,
)


# ---------------------------------------------------------------------------
# Browser Consent UI & Custom Routes
# ---------------------------------------------------------------------------
def _render_consent_html(session: PendingAuthSession, error_msg: str = "") -> str:
    cname = html.escape(session.client_name)
    cid = html.escape(session.client_id)
    ruri = html.escape(str(session.params.redirect_uri))
    with STATE_LOCK:
        workdir = html.escape(str(STATE.workdir))
    req_id = html.escape(session.req_id)
    csrf_tok = html.escape(session.csrf_token)
    err_block = (
        f'<div style="background:#fee2e2;color:#991b1b;padding:10px 12px;border-radius:8px;'
        f'margin-bottom:16px;font-size:14px;">{html.escape(error_msg)}</div>'
        if error_msg
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize Local Agent MCP</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a; color: #f8fafc; display: flex; align-items: center;
      justify-content: center; min-height: 100vh; margin: 0; padding: 16px;
    }}
    .card {{
      background: #1e293b; border: 1px solid #334155; border-radius: 14px;
      max-width: 440px; width: 100%; padding: 28px; box-shadow: 0 20px 40px rgba(0,0,0,0.45);
    }}
    h1 {{ font-size: 20px; margin: 0 0 8px 0; color: #38bdf8; }}
    p.sub {{ font-size: 13px; color: #94a3b8; margin: 0 0 18px 0; line-height: 1.5; }}
    .meta {{
      background: #0f172a; border: 1px solid #334155; border-radius: 8px;
      padding: 12px; font-size: 12px; color: #cbd5e1; margin-bottom: 18px; word-break: break-all;
    }}
    .meta div {{ margin-bottom: 6px; }}
    .meta div:last-child {{ margin-bottom: 0; }}
    label {{ display: block; font-size: 13px; font-weight: 600; margin-bottom: 8px; color: #e2e8f0; }}
    input[type="password"] {{
      width: 100%; box-sizing: border-box; padding: 11px 12px; border-radius: 8px;
      border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 14px;
      margin-bottom: 18px; outline: none;
    }}
    input[type="password"]:focus {{ border-color: #38bdf8; }}
    button {{
      width: 100%; padding: 12px; border: none; border-radius: 8px;
      background: #0284c7; color: white; font-size: 15px; font-weight: 600; cursor: pointer;
    }}
    button:hover {{ background: #0369a1; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize Local Agent MCP</h1>
    <p class="sub">An external MCP client is requesting OAuth 2.1 access to your Windows CLI &amp; UI tools.</p>
    {err_block}
    <div class="meta">
      <div><strong>Client:</strong> {cname} (<code>{cid}</code>)</div>
      <div><strong>Callback:</strong> <code>{ruri}</code></div>
      <div><strong>Workspace:</strong> <code>{workdir}</code></div>
    </div>
    <form method="post" action="/oauth/consent">
      <input type="hidden" name="req" value="{req_id}" />
      <input type="hidden" name="csrf_token" value="{csrf_tok}" />
      <label for="token">Enter your local MCP_AUTH_TOKEN (from .env):</label>
      <input id="token" name="token" type="password" required autofocus placeholder="Paste MCP_AUTH_TOKEN..." />
      <button type="submit">Approve &amp; Connect</button>
    </form>
  </div>
</body>
</html>"""


async def health_route(_: Request) -> Response:
    return JSONResponse({"status": "ok", "service": "local-agent-mcp", "auth": "oauth2.1"})


async def oauth_consent_route(request: Request) -> Response:
    if request.method == "GET":
        req_id = request.query_params.get("req", "")
        session = OAUTH_PROVIDER.pending_auth.get(req_id)
        if not session or (time.time() - session.created_at > 600):
            return HTMLResponse(
                "<h3>Authorization session expired or invalid. Please retry from Gemini.</h3>",
                status_code=400,
            )
        return HTMLResponse(_render_consent_html(session))

    form = await request.form()
    req_id = str(form.get("req", ""))
    submitted_csrf = str(form.get("csrf_token", ""))
    submitted_token = str(form.get("token", ""))
    session = OAUTH_PROVIDER.pending_auth.get(req_id)
    if not session or (time.time() - session.created_at > 600):
        return HTMLResponse(
            "<h3>Authorization session expired or invalid. Please retry from Gemini.</h3>",
            status_code=400,
        )

    if not session.csrf_token or not hmac.compare_digest(
        submitted_csrf.encode("utf-8"), session.csrf_token.encode("utf-8")
    ):
        logger.warning("OAuth consent rejected: invalid CSRF token for req_id=%s", req_id[:8])
        return HTMLResponse(
            "<h3>Invalid CSRF token. Please reload the authorization page and retry.</h3>",
            status_code=403,
        )

    if not OAUTH_PROVIDER.verify_master_secret(submitted_token):
        session.attempts += 1
        remaining = MAX_CONSENT_ATTEMPTS - session.attempts
        if remaining <= 0:
            OAUTH_PROVIDER.pending_auth.pop(req_id, None)
            logger.warning(
                "OAuth consent locked: req_id=%s exceeded %d failed attempts and was invalidated",
                req_id[:8],
                MAX_CONSENT_ATTEMPTS,
            )
            return HTMLResponse(
                "<h3>Too many failed attempts. Authorization session invalidated; please restart from your client.</h3>",
                status_code=403,
            )
        await asyncio.sleep(1.0)
        return HTMLResponse(
            _render_consent_html(
                session,
                f"Invalid MCP_AUTH_TOKEN. Check your local .env file ({remaining} attempt(s) remaining).",
            ),
            status_code=401,
        )

    OAUTH_PROVIDER.pending_auth.pop(req_id, None)
    code = OAUTH_PROVIDER.issue_authorization_code(session)
    redirect_target = construct_redirect_uri(
        str(session.params.redirect_uri),
        code=code,
        state=session.params.state,
    )
    return RedirectResponse(url=redirect_target, status_code=302, headers={"Cache-Control": "no-store"})


def register_auth_routes(mcp_server: MCPServer) -> None:
    mcp_server.custom_route("/health", methods=["GET"])(health_route)
    mcp_server.custom_route("/oauth/consent", methods=["GET", "POST"])(oauth_consent_route)


# ---------------------------------------------------------------------------
# Dynamic OAuth 2.1 Discovery & Tunnel ASGI Middleware
# ---------------------------------------------------------------------------
PROTECTED_RESOURCE_PATHS = {
    "/.well-known/oauth-protected-resource",
    f"/.well-known/oauth-protected-resource{MCP_ENDPOINT_PATH}",
}

AUTH_SERVER_METADATA_PATHS = {
    "/.well-known/oauth-authorization-server",
    f"/.well-known/oauth-authorization-server{MCP_ENDPOINT_PATH}",
    f"{MCP_ENDPOINT_PATH}/.well-known/oauth-authorization-server",
    "/.well-known/openid-configuration",
    f"/.well-known/openid-configuration{MCP_ENDPOINT_PATH}",
    f"{MCP_ENDPOINT_PATH}/.well-known/openid-configuration",
}

VALID_HOST_RE = re.compile(r"^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+)(?::\d{1,5})?$")


class DynamicOAuthTunnelMiddleware:
    """
    Wraps the MCP Streamable HTTP + OAuth 2.1 Starlette app so that:
    1. Public HTTPS tunnel domain is auto-detected from `MCP_PUBLIC_URL` or validated `X-Forwarded-Host` / `Host`.
    2. All RFC 9728 / RFC 8414 / OIDC `.well-known` discovery endpoints return dynamic HTTPS URLs matching the tunnel.
    3. `WWW-Authenticate` on 401 challenges dynamically advertises the public `resource_metadata` URL.
    4. `HEAD` requests (used by Gemini Web's initial probe) return compliant empty bodies.
    5. `X-API-Key` header is translated to Bearer; legacy URL/query token is disabled unless `MCP_ALLOW_URL_TOKEN=true`.
    """

    def __init__(
        self,
        app: Any,
        master_secret: str,
        configured_public_url: str = "",
        allow_url_token: bool = False,
        cors_origins: list[str] | None = None,
    ) -> None:
        self.app = app
        self.master_secret = master_secret
        self.configured_public_url = configured_public_url.strip().rstrip("/")
        self.allow_url_token = allow_url_token
        self.cors_origins = cors_origins if cors_origins is not None else ["*"]
        self._warned_forwarded_host = False

    def _build_cors_headers(self, headers_dict: dict[str, str]) -> list[tuple[bytes, bytes]]:
        req_origin = headers_dict.get("origin", "").strip().rstrip("/")
        allow_origin: bytes | None = None
        vary_origin = False

        if "*" in self.cors_origins:
            allow_origin = b"*"
        elif req_origin and req_origin in self.cors_origins:
            allow_origin = req_origin.encode("latin1")
            vary_origin = True

        hdrs: list[tuple[bytes, bytes]] = [
            (b"access-control-allow-methods", b"GET, HEAD, POST, DELETE, OPTIONS"),
            (
                b"access-control-allow-headers",
                b"Authorization, X-API-Key, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID",
            ),
            (b"access-control-expose-headers", b"Mcp-Session-Id, WWW-Authenticate"),
        ]
        if allow_origin is not None:
            hdrs.insert(0, (b"access-control-allow-origin", allow_origin))
        if vary_origin:
            hdrs.append((b"vary", b"Origin"))
        return hdrs

    def _detect_public_base(self, headers_dict: dict[str, str], scope: dict[str, Any]) -> str:
        if self.configured_public_url:
            return self.configured_public_url

        fwd_host = headers_dict.get("x-forwarded-host", "")
        if fwd_host and not self._warned_forwarded_host:
            self._warned_forwarded_host = True
            logger.warning(
                "MCP_PUBLIC_URL is not set; trusting X-Forwarded-Host header. "
                "Set MCP_PUBLIC_URL in .env to pin your tunnel domain and prevent Host header spoofing."
            )

        raw_host = fwd_host or headers_dict.get("host") or f"127.0.0.1:{CFG.get('MCP_PORT', '18765')}"
        host = raw_host.split(",")[0].strip()
        if not VALID_HOST_RE.match(host):
            logger.warning("Rejected malformed Host/X-Forwarded-Host header; falling back to loopback.")
            host = f"127.0.0.1:{CFG.get('MCP_PORT', '18765')}"

        hostname_only = host.split(":")[0].lower() if not host.startswith("[") else host.split("]")[0].lower() + "]"
        is_local = hostname_only in ("127.0.0.1", "localhost", "[::1]", "::1")

        forwarded_proto = headers_dict.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if forwarded_proto in ("http", "https"):
            scheme = forwarded_proto
        else:
            scheme = scope.get("scheme", "http") if is_local else "https"

        return f"{scheme}://{host}"

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method: str = scope.get("method", "GET").upper()
        path: str = scope.get("path", "/")
        raw_headers: list[tuple[bytes, bytes]] = list(scope.get("headers", []))
        headers_dict = {k.decode("latin1").lower(): v.decode("latin1") for k, v in raw_headers}

        public_base = self._detect_public_base(headers_dict, scope)
        tok_base = CURRENT_PUBLIC_BASE.set(public_base)
        tok_auth = CURRENT_AUTH_HEADER.set(headers_dict.get("authorization", ""))
        cors_headers = self._build_cors_headers(headers_dict)

        try:
            # 1) Browser CORS Preflight
            if method == "OPTIONS":
                await send({"type": "http.response.start", "status": 204, "headers": cors_headers})
                await send({"type": "http.response.body", "body": b""})
                return

            # 2) Dynamic RFC 9728 Protected Resource Metadata
            if path in PROTECTED_RESOURCE_PATHS and method in ("GET", "HEAD"):
                prm = {
                    "resource": f"{public_base}{MCP_ENDPOINT_PATH}",
                    "authorization_servers": [public_base],
                    "scopes_supported": ["mcp:tools"],
                    "bearer_methods_supported": ["header"],
                    "resource_name": "Local Agent MCP Server",
                }
                body = json.dumps(prm).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 200,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"cache-control", b"no-store"),
                            (b"content-length", str(len(body)).encode("ascii")),
                            *cors_headers,
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": b"" if method == "HEAD" else body})
                return

            # 3) Dynamic RFC 8414 / OIDC Authorization Server Metadata
            if path in AUTH_SERVER_METADATA_PATHS and method in ("GET", "HEAD"):
                asm = {
                    "issuer": public_base,
                    "authorization_endpoint": f"{public_base}/authorize",
                    "token_endpoint": f"{public_base}/token",
                    "registration_endpoint": f"{public_base}/register",
                    "revocation_endpoint": f"{public_base}/revoke",
                    "scopes_supported": SUPPORTED_OAUTH_SCOPES,
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "token_endpoint_auth_methods_supported": [
                        "client_secret_post",
                        "client_secret_basic",
                        "none",
                    ],
                    "revocation_endpoint_auth_methods_supported": [
                        "client_secret_post",
                        "client_secret_basic",
                        "none",
                    ],
                    "code_challenge_methods_supported": ["S256"],
                }
                body = json.dumps(asm).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 200,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"cache-control", b"no-store"),
                            (b"content-length", str(len(body)).encode("ascii")),
                            *cors_headers,
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": b"" if method == "HEAD" else body})
                return

            # 4) Header `X-API-Key` and optional URL/Query token (constant-time comparison)
            rewritten_scope = dict(scope)
            injected_bearer: str | None = None

            if self.allow_url_token and self.master_secret and path.startswith("/"):
                parts = path.split("/", 2)
                first_seg = parts[1] if len(parts) >= 2 else ""
                if first_seg and hmac.compare_digest(
                    first_seg.encode("utf-8"), self.master_secret.encode("utf-8")
                ):
                    new_path = "/" + parts[2] if len(parts) == 3 and parts[2] else "/"
                    rewritten_scope["path"] = new_path
                    if "raw_path" in rewritten_scope:
                        rewritten_scope["raw_path"] = new_path.encode("utf-8")
                    injected_bearer = self.master_secret
                    path = new_path

            if not injected_bearer and "authorization" not in headers_dict:
                if "x-api-key" in headers_dict:
                    injected_bearer = headers_dict["x-api-key"].strip()
                elif self.allow_url_token and self.master_secret:
                    qs = scope.get("query_string", b"").decode("latin1")
                    if qs:
                        q_tokens = parse_qs(qs).get("token", [])
                        if q_tokens and hmac.compare_digest(
                            q_tokens[0].strip().encode("utf-8"),
                            self.master_secret.encode("utf-8"),
                        ):
                            injected_bearer = self.master_secret

            if injected_bearer:
                new_hdrs = [(k, v) for k, v in raw_headers if k.lower() != b"authorization"]
                new_hdrs.append((b"authorization", f"Bearer {injected_bearer}".encode("latin1")))
                rewritten_scope["headers"] = new_hdrs
                headers_dict["authorization"] = f"Bearer {injected_bearer}"

            # 5) Handle authenticated HEAD on MCP endpoint cleanly (200 OK)
            if path == MCP_ENDPOINT_PATH and method == "HEAD":
                auth_val = headers_dict.get("authorization", "")
                if auth_val.lower().startswith("bearer "):
                    cand = auth_val[7:].strip()
                    verified = await OAUTH_PROVIDER.load_access_token(cand)
                    if verified is not None:
                        await send(
                            {
                                "type": "http.response.start",
                                "status": 200,
                                "headers": [(b"content-length", b"0"), *cors_headers],
                            }
                        )
                        await send({"type": "http.response.body", "body": b""})
                        return

            async def _send_wrapper(message: dict[str, Any]) -> None:
                if message["type"] == "http.response.start":
                    status_code = message.get("status", 200)
                    out_headers: list[tuple[bytes, bytes]] = []
                    has_www_auth = False

                    for hk, hv in message.get("headers", []):
                        hkl = hk.lower()
                        if hkl == b"www-authenticate" and status_code == 401 and path.startswith(MCP_ENDPOINT_PATH):
                            has_www_auth = True
                            dyn_www = (
                                f'Bearer resource_metadata="{public_base}/.well-known/oauth-protected-resource{MCP_ENDPOINT_PATH}", '
                                f'scope="mcp:tools"'
                            ).encode("latin1")
                            out_headers.append((hk, dyn_www))
                        else:
                            out_headers.append((hk, hv))

                    if status_code == 401 and path.startswith(MCP_ENDPOINT_PATH) and not has_www_auth:
                        dyn_www = (
                            f'Bearer resource_metadata="{public_base}/.well-known/oauth-protected-resource{MCP_ENDPOINT_PATH}", '
                            f'scope="mcp:tools"'
                        ).encode("latin1")
                        out_headers.append((b"www-authenticate", dyn_www))

                    existing_names = {k.lower() for k, _ in out_headers}
                    for ck, cv in cors_headers:
                        if ck.lower() not in existing_names:
                            out_headers.append((ck, cv))

                    message = {**message, "headers": out_headers}
                elif message["type"] == "http.response.body" and method == "HEAD":
                    message = {**message, "body": b""}

                await send(message)

            await self.app(rewritten_scope, receive, _send_wrapper)
        finally:
            CURRENT_PUBLIC_BASE.reset(tok_base)
            CURRENT_AUTH_HEADER.reset(tok_auth)


# ---------------------------------------------------------------------------
# Compact Access Log Middleware (one clean line per request + redaction + 413 cap)
# ---------------------------------------------------------------------------
TRACE_HEADERS = (
    "user-agent",
    "accept",
    "content-type",
    "content-length",
    "transfer-encoding",
    "mcp-protocol-version",
    "mcp-session-id",
    "last-event-id",
    "x-forwarded-for",
    "x-forwarded-proto",
)
MAX_LOG_BODY_BYTES = 2 * 1024 * 1024  # 2 MB cap for POST body buffering


def _summarize_jsonrpc(body: bytes) -> str:
    try:
        data = json.loads(body.decode("utf-8"))
    except Exception:
        return f"<non-json {len(body)}B>"
    items = data if isinstance(data, list) else [data]
    parts: list[str] = []
    for it in items[:5]:
        if not isinstance(it, dict):
            continue
        method = it.get("method")
        if method is None:
            parts.append(f"response(id={it.get('id')})")
            continue
        params = it.get("params") or {}
        if method == "initialize" and isinstance(params, dict):
            cinfo = params.get("clientInfo")
            if isinstance(cinfo, dict) and cinfo.get("name"):
                parts.append(f"initialize ({cinfo.get('name')} {cinfo.get('version', '')})".strip())
            else:
                parts.append("initialize")
        elif method == "tools/call" and isinstance(params, dict) and params.get("name"):
            parts.append(f"tools/call: {params.get('name')}")
        else:
            parts.append(str(method))
    return ", ".join(parts)


class CompactAccessLogMiddleware:
    """
    Replaces uvicorn's duplicate access log + verbose trace dumps with a single clean line
    per request (showing real client IP, HTTP method/path, status, latency, and MCP RPC/tool).
    Redacts any occurrence of `redact_secret` in paths/params before logging.
    Set `MCP_DEBUG_LOG=true` (or `--debug-log`) to enable verbose header/stream tracing.
    """

    def __init__(self, app: Any, debug_log: bool = False, redact_secret: str = "") -> None:
        self.app = app
        self.debug_log = debug_log
        self.redact_secret = redact_secret

    def _redact(self, text: str) -> str:
        out = text
        if self.redact_secret and self.redact_secret in out:
            out = out.replace(self.redact_secret, "[REDACTED]")
        out = re.sub(r"([?&]token=)[^&\s]+", r"\1[REDACTED]", out, flags=re.IGNORECASE)
        return out

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "/")
        if path == "/health" and not self.debug_log:
            await self.app(scope, receive, send)
            return

        safe_path = self._redact(path)
        method: str = scope.get("method", "GET").upper()
        hdrs = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        client = scope.get("client") or ("?", 0)
        real_ip = hdrs.get("x-forwarded-for", "").split(",")[0].strip() or str(client[0])
        has_auth = bool(hdrs.get("authorization") or hdrs.get("x-api-key"))

        receive_fn = receive
        detail = ""
        if method == "POST" and path.endswith(MCP_ENDPOINT_PATH):
            cl_raw = hdrs.get("content-length", "").strip()
            if cl_raw.isdigit() and int(cl_raw) > MAX_LOG_BODY_BYTES:
                err_body = b'{"error":"Payload Too Large"}'
                logger.warning(
                    "%-15s %-6s %-20s 413    0ms  (content-length > %dB)",
                    real_ip,
                    method,
                    safe_path,
                    MAX_LOG_BODY_BYTES,
                )
                await send(
                    {
                        "type": "http.response.start",
                        "status": 413,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(err_body)).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": err_body})
                return

            chunks: list[bytes] = []
            total_bytes = 0
            more = True
            while more:
                msg = await receive()
                if msg["type"] == "http.disconnect":
                    return
                chunk = msg.get("body", b"")
                total_bytes += len(chunk)
                if total_bytes > MAX_LOG_BODY_BYTES:
                    err_body = b'{"error":"Payload Too Large"}'
                    logger.warning(
                        "%-15s %-6s %-20s 413    0ms  (body > %dB)",
                        real_ip,
                        method,
                        safe_path,
                        MAX_LOG_BODY_BYTES,
                    )
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 413,
                            "headers": [
                                (b"content-type", b"application/json"),
                                (b"content-length", str(len(err_body)).encode("ascii")),
                            ],
                        }
                    )
                    await send({"type": "http.response.body", "body": err_body})
                    return
                chunks.append(chunk)
                more = bool(msg.get("more_body", False))
            body = b"".join(chunks)
            detail = _summarize_jsonrpc(body)
            replayed = False

            async def _replay_receive() -> dict[str, Any]:
                nonlocal replayed
                if not replayed:
                    replayed = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            receive_fn = _replay_receive
        elif method == "GET" and path.endswith(MCP_ENDPOINT_PATH):
            detail = "SSE stream"

        if self.debug_log:
            hdr_info = " ".join(f"{h}={self._redact(hdrs[h])!r}" for h in TRACE_HEADERS if h in hdrs)
            logger.debug("--> %s %s from=%s %s %s", method, safe_path, real_ip, detail, hdr_info)

        t0 = time.monotonic()
        status_code: int = 0

        async def _send_wrap(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 0))
                elapsed_ms = (time.monotonic() - t0) * 1000
                if path == "/favicon.ico" and status_code < 500 and not self.debug_log:
                    await send(message)
                    return

                extra = detail
                if status_code == 401 and not has_auth:
                    extra = f"{extra} (no auth)".strip() if extra else "(no auth)"
                elif status_code == 404 and path.endswith(MCP_ENDPOINT_PATH):
                    extra = f"{extra} (session expired)".strip() if extra else "(session expired)"

                log_fn = logger.error if status_code >= 500 else logger.info
                suffix = f"  {extra}" if extra else ""
                log_fn("%-15s %-6s %-20s %3d %4.0fms%s", real_ip, method, safe_path, status_code, elapsed_ms, suffix)
            await send(message)

        try:
            await self.app(scope, receive_fn, _send_wrap)
        except asyncio.CancelledError:
            raise
        except (ConnectionResetError, BrokenPipeError):
            if self.debug_log:
                logger.debug("Client %s disconnected during %s %s", real_ip, method, safe_path)
        except Exception:
            logger.exception("Unhandled error for %s %s from %s", method, safe_path, real_ip)
            raise
        finally:
            if self.debug_log and status_code:
                elapsed_ms = (time.monotonic() - t0) * 1000
                if elapsed_ms > 3000:
                    logger.debug(".. %s %s stream closed after %.0fms", method, safe_path, elapsed_ms)
