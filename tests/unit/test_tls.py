import os
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

import pytest

from unifi_firewall.client import UniFiClient
from unifi_firewall.config import load_settings
from unifi_firewall.exceptions import ConfigurationError, ControllerConnectionError
from unifi_firewall.tls import tls_context


@pytest.fixture(autouse=True)
def isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for name in list(os.environ):
        if name.upper().startswith("UNIFI_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("UNIFI_API_KEY", "synthetic-only")
    monkeypatch.setenv("UNIFI_BASE_URL", "https://controller.example.com")


def test_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_CONNECT_IP", "")
    monkeypatch.setenv("UNIFI_CA_BUNDLE", "")
    settings = load_settings()
    assert settings.connect_ip is None and settings.ca_bundle is None
    ctx = tls_context(None)
    assert ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED


def test_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_CONNECT_IP", "invalid")
    with pytest.raises(ConfigurationError, match="connect_ip"):
        load_settings()
    monkeypatch.delenv("UNIFI_CONNECT_IP")
    monkeypatch.setenv("UNIFI_VERIFY_SSL", "false")
    with pytest.raises(ConfigurationError, match="verify_ssl"):
        load_settings()


def test_bad_bundle() -> None:
    path = Path("missing.pem")
    with pytest.raises(ConfigurationError):
        tls_context(path)
    path.write_text("invalid")
    with pytest.raises(ConfigurationError):
        tls_context(path)


@pytest.mark.parametrize("case", ["valid", "wrong-name", "untrusted"])
def test_tls(case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=controller.example.com",
            "-addext",
            "subjectAltName=DNS:controller.example.com",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ],
        check=True,
        stderr=subprocess.PIPE,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("cert.pem", "key.pem")
    hosts: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            hosts.append(self.headers.get("Host"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"offset":0,"totalCount":0,"data":[]}')

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        server.timeout = 3
        port = server.server_port
        host = "wrong.example.com" if case == "wrong-name" else "controller.example.com"
        monkeypatch.setenv("UNIFI_BASE_URL", f"https://{host}:{port}")
        monkeypatch.setenv("UNIFI_CONNECT_IP", "127.0.0.1")
        if case != "untrusted":
            monkeypatch.setenv("UNIFI_CA_BUNDLE", "cert.pem")
        thread = Thread(target=server.handle_request, daemon=True)
        thread.start()
        with UniFiClient(load_settings()) as client:
            if case == "valid":
                assert client.list_sites() == []
                assert hosts == [f"{host}:{port}"]
            else:
                with pytest.raises(ControllerConnectionError):
                    client.list_sites()
                assert not hosts
        thread.join(timeout=4)
        assert not thread.is_alive()
