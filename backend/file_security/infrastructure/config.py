import math
import os
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Settings:
    root_path: str
    clamav_enabled: bool
    clamav_host: str
    clamav_port: int
    policy_version: str
    parser_timeout_seconds: float
    parser_max_processes: int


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
    try:
        timeout = float(os.environ.get("PARSER_TIMEOUT_SECONDS", "10"))
    except ValueError as exc:
        raise ValueError("PARSER_TIMEOUT_SECONDS must be a number") from exc
    try:
        max_processes = int(os.environ.get("PARSER_MAX_PROCESSES", "4"))
    except ValueError as exc:
        raise ValueError("PARSER_MAX_PROCESSES must be an integer") from exc
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("PARSER_TIMEOUT_SECONDS must be finite and > 0")
    if max_processes < 1:
        raise ValueError("PARSER_MAX_PROCESSES must be >= 1")
    return Settings(
        root_path=_read_root_path(),
        parser_timeout_seconds=timeout,
        parser_max_processes=max_processes,
        clamav_enabled=_read_bool("FILE_SECURITY_CLAMAV_ENABLED", True),
        clamav_host=os.environ.get("CLAMAV_HOST", "127.0.0.1"),
        clamav_port=int(os.environ.get("CLAMAV_PORT", "3310")),
        # Security semantics version; independent of application patch releases.
        policy_version=os.environ.get("POLICY_VERSION", "1.4.0"),
    )
