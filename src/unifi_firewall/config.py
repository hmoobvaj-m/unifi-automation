import re
from ipaddress import IPv4Address
from pathlib import Path

from pydantic import AnyHttpUrl, Field, SecretStr, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .exceptions import ConfigurationError


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="UNIFI_",
        env_file=".env",
        env_file_encoding="utf-8",
        hide_input_in_errors=True,
        frozen=True,
    )

    base_url: AnyHttpUrl = Field(repr=False)
    api_key: SecretStr = Field(repr=False, exclude=True)
    site_id: str | None = Field(default=None, repr=False)
    timeout: float = Field(default=30, gt=0, allow_inf_nan=False)
    verify_ssl: bool = True
    dry_run: bool = True
    connect_ip: IPv4Address | None = Field(default=None, repr=False)
    ca_bundle: Path | None = Field(default=None, repr=False)

    @field_validator("connect_ip", "ca_bundle", mode="before")
    @classmethod
    def optional_value(cls, value: object) -> object:
        return None if value == "" else value

    @field_validator("verify_ssl")
    @classmethod
    def require_tls(cls, value: bool) -> bool:
        if not value:
            raise ValueError("TLS verification is required")
        return value

    @field_validator("base_url", mode="before")
    @classmethod
    def check_origin(cls, value: str) -> str:
        if not re.fullmatch(r"https://[^/?#@\\\s]+/?", value):
            raise ValueError("Expected an HTTPS origin")
        return value

    @field_validator("api_key")
    @classmethod
    def check_key(cls, value: SecretStr) -> SecretStr:
        key = value.get_secret_value()
        if not key or not key.isascii() or not key.isprintable() or " " in key:
            raise ValueError("Invalid API key")
        return value

    @field_validator("site_id")
    @classmethod
    def normalize_site(cls, value: str | None) -> str | None:
        return (value or "").strip() or None


def load_settings() -> Settings:
    try:
        return Settings()  # pyright: ignore[reportCallIssue]
    except ValidationError as exc:
        names = {str(e["loc"][0]) for e in exc.errors() if e["loc"]}
        fields = sorted(names.intersection(Settings.model_fields)) or ["environment"]
        message = "Check UniFi settings: " + ", ".join(fields)
    except (OSError, UnicodeError):
        message = "Cannot read the environment file"
    raise ConfigurationError(message)
