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
    inspection_max_concurrent: int
    batch_max_files: int
    batch_max_total_bytes: int
    batch_max_concurrency: int
    clean_files: bool
    optimize_files: bool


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
    inspection_limit = _positive_int("INSPECTION_MAX_CONCURRENT", 8)
    batch_concurrency = _positive_int("BATCH_MAX_CONCURRENCY", 4)
    if batch_concurrency > inspection_limit:
        raise ValueError("BATCH_MAX_CONCURRENCY must be <= INSPECTION_MAX_CONCURRENT")
    return Settings(
        clean_files=_read_bool("FILE_SECURITY_CLEAN_FILES", True),
        optimize_files=_read_bool("FILE_SECURITY_OPTIMIZE_FILES", False),
        inspection_max_concurrent=inspection_limit,
        batch_max_files=_positive_int("BATCH_MAX_FILES", 20),
        batch_max_total_bytes=_positive_int("BATCH_MAX_TOTAL_BYTES", 100 * 1024 * 1024),
        batch_max_concurrency=batch_concurrency,
        root_path=_read_root_path(),
        parser_timeout_seconds=timeout,
        parser_max_processes=max_processes,
        clamav_enabled=_read_bool("FILE_SECURITY_CLAMAV_ENABLED", True),
        clamav_host=os.environ.get("CLAMAV_HOST", "127.0.0.1"),
        clamav_port=int(os.environ.get("CLAMAV_PORT", "3310")),
        # Security semantics version; independent of application patch releases.
        policy_version=os.environ.get("POLICY_VERSION", "1.4.0"),
    )


def _positive_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < 1:
        raise ValueError(f"{name} must be >= 1")
    return value
