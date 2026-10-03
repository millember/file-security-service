import os
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Settings:
    api_token: str
    root_path: str
    clamav_enabled: bool
    clamav_host: str
    clamav_port: int
    policy_version: str


def _read_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default

    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean value")


def _read_root_path() -> str:
    root_path = os.environ.get("FILE_SECURITY_ROOT_PATH", "").strip()
    if not root_path:
        return ""
    if not root_path.startswith("/"):
        raise ValueError("FILE_SECURITY_ROOT_PATH must start with /")
    return root_path.rstrip("/")


def load_settings() -> Settings:
    return Settings(
        api_token=os.environ.get("FILE_SECURITY_API_TOKEN", "dev-project-token"),
        root_path=_read_root_path(),
        clamav_enabled=_read_bool("FILE_SECURITY_CLAMAV_ENABLED", True),
        clamav_host=os.environ.get("CLAMAV_HOST", "127.0.0.1"),
        clamav_port=int(os.environ.get("CLAMAV_PORT", "3310")),
        policy_version=os.environ.get("POLICY_VERSION", "1.0.0"),
    )
