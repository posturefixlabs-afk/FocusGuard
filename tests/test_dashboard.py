import json
import threading
import urllib.error
import urllib.request

import pytest

from focusguard.dashboard import create_dashboard_server, load_or_create_token


def request(url, token=None, method="GET", body=None, host=None):
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    else:
        data = None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    if host:
        req.add_header("Host", host)
    return urllib.request.urlopen(req, timeout=3)


def test_dashboard_token_is_generated_and_private(tmp_path):
    path = tmp_path / "dashboard.token"
    token = load_or_create_token(path)
    assert len(token) >= 32
    assert load_or_create_token(path) == token
    assert path.stat().st_mode & 0o777 == 0o600


def test_dashboard_remote_binding_requires_tls(tmp_path):
    with pytest.raises(ValueError, match="explicit opt-in and TLS"):
        create_dashboard_server(token="x" * 40, host="0.0.0.0")


def test_dashboard_requires_token_and_serves_local_ui(tmp_path):
    config = tmp_path / "policy.json"
    server = create_dashboard_server(token="t" * 40, policy_path=config, port=0,
                                     apply=lambda policy: None)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        page = request(base + "/")
        assert "FocusGuard" in page.read().decode()
        assert page.headers["X-Frame-Options"] == "DENY"
        assert page.headers["X-Content-Type-Options"] == "nosniff"
        with pytest.raises(urllib.error.HTTPError) as error:
            request(base + "/api/status")
        assert error.value.code == 401
        response = request(base + "/api/status", token="t" * 40)
        assert response.status == 200
        assert "enabled_categories" in response.read().decode()
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()


def test_dashboard_rejects_nonlocal_host_header(tmp_path):
    server = create_dashboard_server(token="t" * 40, policy_path=tmp_path / "policy.json", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with pytest.raises(urllib.error.HTTPError) as error:
            request(base + "/api/status", token="t" * 40, host="attacker.example")
        assert error.value.code == 403
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()


def test_dashboard_category_update_rolls_back_on_apply_failure(tmp_path):
    config = tmp_path / "policy.json"
    from focusguard.policy import Policy
    Policy(categories={"adult": {"adult.example"}, "social": {"social.example"}}).save(config)
    server = create_dashboard_server(token="t" * 40, policy_path=config, port=0,
                                     apply=lambda policy: (_ for _ in ()).throw(RuntimeError("failed")))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with pytest.raises(urllib.error.HTTPError) as error:
            request(base + "/api/categories", token="t" * 40, method="POST",
                    body={"social": True, "entertainment": False})
        assert error.value.code == 400
        assert Policy.load(config).enabled_categories == {"adult"}
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()



def test_remote_dashboard_requires_tls_and_explicit_opt_in():
    with pytest.raises(ValueError, match="explicit opt-in and TLS"):
        create_dashboard_server(token="t" * 40, host="192.168.18.12")


def test_dashboard_certificate_is_pinned_and_private(tmp_path):
    import shutil
    from focusguard.dashboard import create_dashboard_certificate

    if shutil.which("openssl") is None:
        pytest.skip("openssl is unavailable")
    cert = tmp_path / "dashboard.crt"
    key = tmp_path / "dashboard.key"
    fingerprint = create_dashboard_certificate("192.168.18.12", certfile=cert, keyfile=key)
    assert len(fingerprint) == 64
    assert key.stat().st_mode & 0o777 == 0o600
    assert cert.exists()
    with pytest.raises(FileExistsError):
        create_dashboard_certificate("192.168.18.12", certfile=cert, keyfile=key)

import time


def test_dashboard_rejects_category_edits_during_active_focus(tmp_path):
    from focusguard.policy import Policy
    config = tmp_path / "policy.json"
    state = tmp_path / "session.json"
    Policy(categories={"adult": {"adult.example"}, "social": {"social.example"}}).save(config)
    state.write_text(json.dumps({
        "previous_enabled_categories": ["adult"],
        "ends_at": time.time() + 600,
        "duration_minutes": 10,
        "source": "manual",
    }))
    server = create_dashboard_server(token="t" * 40, policy_path=config,
                                     focus_state=state, port=0, apply=lambda p: None)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with pytest.raises(urllib.error.HTTPError) as error:
            request(base + "/api/categories", token="t" * 40, method="POST",
                    body={"social": True, "entertainment": True})
        assert error.value.code == 400
        assert Policy.load(config).enabled_categories == {"adult"}
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()

def test_dashboard_can_manage_configured_application_blocklist(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import focusguard.app_blocker as app_blocker
    import focusguard.dashboard as dashboard
    monkeypatch.setattr(app_blocker.pwd, "getpwnam",
                        lambda name: SimpleNamespace(pw_uid=1000, pw_name=name))
    config = tmp_path / "policy.json"
    app_config = tmp_path / "apps.json"
    app_config.write_text(json.dumps({
        "target_uid": 1000, "target_user": "daniel", "process_names": []
    }))
    monkeypatch.setattr(dashboard, "APP_BLOCK_CONFIG", app_config)
    server = create_dashboard_server(token="t" * 40, policy_path=config, port=0,
                                     apply=lambda p: None)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        response = request(base + "/api/apps", token="t" * 40, method="POST",
                           body={"action": "add", "process": "vlc"})
        assert "vlc" in response.read().decode()
        response = request(base + "/api/apps", token="t" * 40, method="POST",
                           body={"action": "remove", "process": "vlc"})
        assert "vlc" not in response.read().decode()
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()

def test_dashboard_can_add_and_remove_custom_domains(tmp_path):
    from focusguard.policy import Policy
    config = tmp_path / "policy.json"
    Policy(categories={"adult": {"adult.example"}}).save(config)
    server = create_dashboard_server(token="t" * 40, policy_path=config, port=0,
                                     apply=lambda p: None)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        response = request(base + "/api/domains", token="t" * 40, method="POST",
                           body={"action": "add", "domain": "WWW.Example.com"})
        assert "www.example.com" in response.read().decode()
        assert Policy.load(config).custom_domains == {"www.example.com"}
        response = request(base + "/api/domains", token="t" * 40, method="POST",
                           body={"action": "remove", "domain": "www.example.com"})
        assert Policy.load(config).custom_domains == set()
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()
