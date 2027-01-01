import os
from pathlib import Path

import pytest

from unifi_firewall.config import load_settings
from unifi_firewall.exceptions import ConfigurationError


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for name in list(os.environ):
        if name.upper().startswith("UNIFI_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("UNIFI_BASE_URL", "https://controller.example.com:8443")
    monkeypatch.setenv("UNIFI_API_KEY", "synthetic-only")


def test_defaults() -> None:
    settings = load_settings()
    assert settings.verify_ssl and settings.dry_run
    assert settings.site_id is None
    assert settings.timeout == 30
    assert settings.base_url.port == 8443
    assert settings.api_key.get_secret_value() == "synthetic-only"
    assert "synthetic-only" not in repr(settings)
    assert "api_key" not in settings.model_dump()


def test_dotenv(monkeypatch: pytest.MonkeyPatch) -> None:
    Path(".env").write_text("UNIFI_TIMEOUT=12\nUNIFI_SITE_ID=\nUNIFI_DRY_RUN=false\n")
    assert load_settings().site_id is None
    assert load_settings().timeout == 12
    monkeypatch.setenv("UNIFI_TIMEOUT", "5")
    monkeypatch.setenv("UNIFI_SITE_ID", " demo ")
    settings = load_settings()
    assert settings.timeout == 5 and settings.site_id == "demo"
    assert not settings.dry_run


@pytest.mark.parametrize("name", ["UNIFI_API_KEY", "UNIFI_BASE_URL"])
def test_missing(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(name)
    with pytest.raises(ConfigurationError):
        load_settings()


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("BASE_URL", "http://example.com"),
        ("BASE_URL", "https://user:pass@example.com"),
        ("BASE_URL", "https://example.com/path"),
        ("BASE_URL", "https://example.com?key=demo"),
        ("BASE_URL", "https://example.com#demo"),
        ("BASE_URL", "https://example.com:99999"),
        ("API_KEY", ""),
        ("API_KEY", "synthetic only"),
        ("API_KEY", "demo\nheader"),
        ("TIMEOUT", "0"),
        ("TIMEOUT", "-1"),
        ("TIMEOUT", "inf"),
        ("TIMEOUT", "nan"),
        ("DRY_RUN", "maybe"),
        ("VERIFY_SSL", "maybe"),
    ],
)
def test_invalid(name: str, value: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(f"UNIFI_{name}", value)
    with pytest.raises(ConfigurationError) as error:
        load_settings()
    assert name.lower() in str(error.value)
    assert not value or value not in str(error.value)


def test_bad_encoding() -> None:
    Path(".env").write_bytes(bytes([255]))
    with pytest.raises(ConfigurationError):
        load_settings()
