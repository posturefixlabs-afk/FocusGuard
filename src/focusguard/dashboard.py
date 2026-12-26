"""Loopback-only management dashboard with token-authenticated JSON controls."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import ipaddress
import json
import os
import ssl
import subprocess
from pathlib import Path
import secrets
from typing import Callable
from urllib.parse import urlparse

from .focus import DEFAULT_STATE, focus_status, start_focus, stop_focus
from .app_blocker import DEFAULT_CONFIG as APP_BLOCK_CONFIG, add_blocked_app, load_app_config, remove_blocked_app
from .hosts import atomic_write
from .policy import Policy
from .domains import normalize_domain

DASHBOARD_TOKEN = Path("/var/lib/focusguard/dashboard.token")
DASHBOARD_CERT = Path("/etc/focusguard/dashboard.crt")
DASHBOARD_KEY = Path("/etc/focusguard/dashboard.key")
DASHBOARD_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FocusGuard</title><style>
:root{color-scheme:dark;font-family:Inter,system-ui,sans-serif;background:#10151d;color:#edf2f7}
body{max-width:850px;margin:40px auto;padding:0 18px}h1{letter-spacing:-.04em;font-size:2.2rem}
p,small{color:#aab7c6}.panel{background:#1b2532;border:1px solid #304052;border-radius:14px;padding:20px;margin:16px 0}
button,input{font:inherit;border-radius:8px;padding:10px;border:1px solid #40536a;background:#111a25;color:#edf2f7}
button{cursor:pointer;background:#284b70}button:disabled{opacity:.5;cursor:wait}
.row{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
input{min-width:0;flex:1}.status{font-family:ui-monospace,monospace;white-space:pre-wrap;color:#b9d7ff}
</style></head><body><h1>FocusGuard</h1><p>Local protection control panel. This dashboard listens only on this computer.</p>
<section class="panel"><h2>Access</h2><div class="row"><input id="token" type="password" placeholder="Dashboard access token"><button id="connect">Connect</button></div><small>The token is shown in the terminal that started the dashboard. It is kept only in this browser tab.</small></section>
<section class="panel"><h2>Protection status</h2><div id="status" class="status">Connect to load status.</div><button id="refresh">Refresh status</button></section>
<section class="panel"><h2>Blocking categories</h2><p>Adult protection is mandatory and cannot be disabled.</p><div class="row"><label><input type="checkbox" id="social"> Social sites</label><label><input type="checkbox" id="entertainment"> Entertainment</label><button id="save">Apply categories</button></div></section>
<section class="panel"><h2>Focus session</h2><div class="row"><input id="minutes" type="number" min="5" max="480" value="50"><button id="start">Start focus</button><button id="stop">Stop focus</button></div><small>Starting focus temporarily enables social and entertainment blocking. Automatic expiry needs the watchdog timer.</small></section>
<section class="panel"><h2>Application blocking</h2><div class="row"><input id="appName" placeholder="Process name, e.g. vlc"><button id="addApp">Block app</button><button id="removeApp">Unblock app</button></div><small>Requires the Linux application-blocker service to be installed. Changes reload automatically.</small></section>
<section class="panel"><h2>Custom blocked domains</h2><div class="row"><input id="domainName" placeholder="example.com"><button id="addDomain">Add domain</button><button id="removeDomain">Remove domain</button></div></section>
<script>
const $=id=>document.getElementById(id);let token=sessionStorage.getItem("fg-token")||"";
$("token").value=token;
async function api(path,method="GET",body){const r=await fetch(path,{method,headers:{"Authorization":"Bearer "+token,"Content-Type":"application/json"},body:body?JSON.stringify(body):undefined});const data=await r.json();if(!r.ok)throw Error(data.error||r.statusText);return data}
async function refresh(){try{const s=await api("/api/status");$("status").textContent=JSON.stringify(s,null,2);$("social").checked=s.enabled_categories.includes("social");$("entertainment").checked=s.enabled_categories.includes("entertainment")}catch(e){$("status").textContent=e.message}}
$("connect").onclick=()=>{token=$("token").value.trim();sessionStorage.setItem("fg-token",token);refresh()};
$("refresh").onclick=refresh;
$("save").onclick=async()=>{try{await api("/api/categories","POST",{social:$("social").checked,entertainment:$("entertainment").checked});await refresh()}catch(e){alert(e.message)}};
$("start").onclick=async()=>{try{await api("/api/focus/start","POST",{minutes:Number($("minutes").value)});await refresh()}catch(e){alert(e.message)}};
$("stop").onclick=async()=>{try{await api("/api/focus/stop","POST",{});await refresh()}catch(e){alert(e.message)}};
$("addApp").onclick=async()=>{try{await api("/api/apps","POST",{action:"add",process:$("appName").value.trim()});await refresh()}catch(e){alert(e.message)}};
$("removeApp").onclick=async()=>{try{await api("/api/apps","POST",{action:"remove",process:$("appName").value.trim()});await refresh()}catch(e){alert(e.message)}};
$("addDomain").onclick=async()=>{try{await api("/api/domains","POST",{action:"add",domain:$("domainName").value.trim()});await refresh()}catch(e){alert(e.message)}};
$("removeDomain").onclick=async()=>{try{await api("/api/domains","POST",{action:"remove",domain:$("domainName").value.trim()});await refresh()}catch(e){alert(e.message)}};
if(token)refresh();
</script></body></html>"""


def load_or_create_token(path: Path = DASHBOARD_TOKEN) -> str:
    if path.is_symlink():
        raise RuntimeError("refusing to use a symlink as the dashboard token file")
    if path.exists():
        token = path.read_text(encoding="utf-8").strip()
        if len(token) < 32:
            raise RuntimeError("dashboard token file is invalid; remove it and restart to create a new token")
        os.chmod(path, 0o600)
        return token
    token = secrets.token_urlsafe(36)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, token + "\n")
    os.chmod(path, 0o600)
    return token


def create_dashboard_server(
    *, token: str, policy_path: Path = Path("/etc/focusguard/policy.json"),
    focus_state: Path = DEFAULT_STATE, host: str = "127.0.0.1", port: int = 8765,
    apply: Callable | None = None, certfile: Path | None = None,
    keyfile: Path | None = None, allow_remote: bool = False,
) -> ThreadingHTTPServer:
    loopback = host in {"127.0.0.1", "::1"}
    if not loopback:
        if not allow_remote or certfile is None or keyfile is None:
            raise ValueError("remote dashboard access requires explicit opt-in and TLS certificate/key")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError("remote dashboard host must be a literal IP address") from exc
        if ip.is_loopback or not ip.is_private or ip.version != 4:
            raise ValueError("remote dashboard must bind to a private LAN IPv4 address")
        if certfile.is_symlink() or keyfile.is_symlink() or not certfile.is_file() or not keyfile.is_file():
            raise ValueError("TLS certificate and key must be regular non-symlink files")
        if keyfile.stat().st_mode & 0o077:
            raise PermissionError("TLS private key permissions must be 0600 or stricter")
    if len(token) < 32:
        raise ValueError("dashboard token must contain at least 32 characters")

    class Handler(BaseHTTPRequestHandler):
        server_version = "FocusGuardDashboard/1"

        def log_message(self, fmt, *args):
            return

        def _json(self, status: int, value: dict):
            payload = json.dumps(value).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(payload)

        def _authorized(self) -> bool:
            host_header = self.headers.get("Host", "")
            host_name = host_header.rsplit(":", 1)[0].strip("[]")
            allowed_hosts = {"127.0.0.1", "localhost", "::1", host}
            if host_name not in allowed_hosts:
                self._json(403, {"error": "Host header does not match the configured dashboard address"})
                return False
            supplied = self.headers.get("Authorization", "")
            expected = "Bearer " + token
            if not secrets.compare_digest(supplied, expected):
                self._json(401, {"error": "dashboard token required"})
                return False
            return True

        def _read_body(self) -> dict:
            raw_length = self.headers.get("Content-Length", "0")
            if not raw_length.isdigit() or int(raw_length) > 4096:
                raise ValueError("request body is invalid or too large")
            raw = self.rfile.read(int(raw_length))
            value = json.loads(raw or b"{}")
            if not isinstance(value, dict):
                raise ValueError("request body must be a JSON object")
            return value

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/":
                payload = DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
                self.end_headers()
                self.wfile.write(payload)
                return
            if path != "/api/status":
                self._json(404, {"error": "not found"})
                return
            if not self._authorized():
                return
            try:
                policy = Policy.load(policy_path) if policy_path.exists() else Policy()
                session = focus_status(state_path=focus_state)
                nm_active = Path("/var/lib/focusguard/networkmanager-state.json").exists()
                resolved_active = Path("/var/lib/focusguard/systemd-resolved-state.json").exists()
                backend = ("conflict" if nm_active and resolved_active else
                           "networkmanager" if nm_active else
                           "systemd-resolved" if resolved_active else "none")
                self._json(200, {
                    "dns_backend": backend,
                    "enabled_categories": sorted(policy.enabled_categories),
                    "domain_counts": {key: len(value) for key, value in policy.categories.items()},
                    "custom_domain_count": len(policy.custom_domains),
                    "custom_domains": sorted(policy.custom_domains),
                    "focus_session": session,
                    "application_blocklist": load_app_config(APP_BLOCK_CONFIG),
                })
            except (OSError, ValueError, RuntimeError) as exc:
                self._json(500, {"error": str(exc)})

        def do_POST(self):
            if not self._authorized():
                return
            path = urlparse(self.path).path
            try:
                data = self._read_body()
                policy = Policy.load(policy_path) if policy_path.exists() else Policy()
                if path == "/api/categories":
                    session = focus_status(state_path=focus_state)
                    if session:
                        raise RuntimeError("stop or restore the recorded focus session before changing categories")
                    previous = policy.to_dict()
                    for category in ("social", "entertainment"):
                        enabled = data.get(category)
                        if type(enabled) is not bool:
                            raise ValueError(f"{category} must be true or false")
                        if enabled:
                            policy.enabled_categories.add(category)
                        else:
                            policy.enabled_categories.discard(category)
                    try:
                        policy.save(policy_path)
                        if apply:
                            apply(policy)
                        else:
                            from .enforcement import apply_active_policy
                            apply_active_policy(policy)
                    except Exception:
                        restored = Policy.from_dict(previous)
                        restored.save(policy_path)
                        try:
                            if apply:
                                apply(restored)
                            else:
                                from .enforcement import apply_active_policy
                                apply_active_policy(restored)
                        except Exception:
                            pass
                        raise
                    self._json(200, {"ok": True, "enabled_categories": sorted(policy.enabled_categories)})
                    return
                if path == "/api/domains":
                    domain = data.get("domain")
                    action = data.get("action")
                    if not isinstance(domain, str):
                        raise ValueError("domain must be a string")
                    normalized = normalize_domain(domain)
                    previous = policy.to_dict()
                    if action == "add":
                        policy.custom_domains.add(normalized)
                    elif action == "remove":
                        policy.custom_domains.discard(normalized)
                    else:
                        raise ValueError("domain action must be add or remove")
                    try:
                        policy.save(policy_path)
                        if apply:
                            apply(policy)
                        else:
                            from .enforcement import apply_active_policy
                            apply_active_policy(policy)
                    except Exception:
                        restored = Policy.from_dict(previous)
                        restored.save(policy_path)
                        try:
                            if apply:
                                apply(restored)
                            else:
                                from .enforcement import apply_active_policy
                                apply_active_policy(restored)
                        except Exception:
                            pass
                        raise
                    self._json(200, {"ok": True, "custom_domains": sorted(policy.custom_domains)})
                    return
                if path == "/api/apps":
                    config = load_app_config(APP_BLOCK_CONFIG)
                    if not config.get("target_user"):
                        raise RuntimeError("configure the application blocker target user with 'sudo focusguard app-block-add NAME' first")
                    process = data.get("process")
                    action = data.get("action")
                    if not isinstance(process, str):
                        raise ValueError("process must be a string")
                    if action == "add":
                        updated = add_blocked_app(process, config["target_user"], path=APP_BLOCK_CONFIG)
                    elif action == "remove":
                        remove_blocked_app(process, path=APP_BLOCK_CONFIG)
                        updated = load_app_config(APP_BLOCK_CONFIG)
                    else:
                        raise ValueError("application action must be add or remove")
                    self._json(200, {"ok": True, "application_blocklist": updated})
                    return
                if path == "/api/focus/start":
                    minutes = data.get("minutes")
                    session = start_focus(policy, minutes, policy_path=policy_path,
                                           state_path=focus_state, **({"apply": apply} if apply else {}))
                    self._json(200, {"ok": True, "focus_session": session})
                    return
                if path == "/api/focus/stop":
                    stopped = stop_focus(policy, policy_path=policy_path, state_path=focus_state,
                                          **({"apply": apply} if apply else {}))
                    self._json(200, {"ok": True, "stopped": stopped})
                    return
                self._json(404, {"error": "not found"})
            except (OSError, ValueError, RuntimeError, TypeError) as exc:
                self._json(400, {"error": str(exc)})

    server = ThreadingHTTPServer((host, port), Handler)
    if certfile is not None and keyfile is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(certfile), str(keyfile))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def create_dashboard_certificate(
    ip_address: str, *, certfile: Path = DASHBOARD_CERT, keyfile: Path = DASHBOARD_KEY,
    runner: Callable = subprocess.run,
) -> str:
    try:
        address = ipaddress.ip_address(ip_address)
    except ValueError as exc:
        raise ValueError("certificate address must be a valid IP address") from exc
    if address.is_loopback or not address.is_private or address.version != 4:
        raise ValueError("certificate address must be a private IPv4 LAN address")
    if certfile.exists() or keyfile.exists() or certfile.is_symlink() or keyfile.is_symlink():
        raise FileExistsError("dashboard certificate or key already exists; refusing to overwrite")
    certfile.parent.mkdir(parents=True, exist_ok=True)
    keyfile.parent.mkdir(parents=True, exist_ok=True)
    try:
        runner([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(keyfile), "-out", str(certfile), "-days", "365",
            "-subj", "/CN=FocusGuard", "-addext", f"subjectAltName=IP:{address}",
        ], check=True, capture_output=True, text=True, timeout=30)
        os.chmod(keyfile, 0o600)
        os.chmod(certfile, 0o644)
        return certificate_fingerprint(certfile)
    except Exception:
        keyfile.unlink(missing_ok=True)
        certfile.unlink(missing_ok=True)
        raise


def certificate_fingerprint(certfile: Path) -> str:
    pem = certfile.read_text(encoding="ascii")
    der = ssl.PEM_cert_to_DER_cert(pem)
    return hashlib.sha256(der).hexdigest()


def serve_dashboard(
    *, token_path: Path = DASHBOARD_TOKEN, port: int = 8765,
    host: str = "127.0.0.1", certfile: Path | None = None,
    keyfile: Path | None = None,
) -> None:
    token = load_or_create_token(token_path)
    remote = host not in {"127.0.0.1", "::1"}
    server = create_dashboard_server(
        token=token, port=port, host=host, certfile=certfile,
        keyfile=keyfile, allow_remote=remote,
    )
    scheme = "https" if remote else "http"
    print(f"FocusGuard dashboard: {scheme}://{host}:{port}")
    if remote:
        print(f"TLS certificate SHA-256 fingerprint: {certificate_fingerprint(certfile)}")
        print("LAN access is enabled only on the selected private IP. No firewall rules were changed.")
    print(f"Dashboard access token: {token}")
    print("Keep the token and certificate fingerprint private. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
