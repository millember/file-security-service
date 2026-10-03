import pytest

from file_security.infrastructure.config import load_settings


def test_clamav_is_enabled_by_default(monkeypatch) -> None:
    monkeypatch.delenv("FILE_SECURITY_CLAMAV_ENABLED", raising=False)

    assert load_settings().clamav_enabled is True


def test_clamav_can_be_disabled(monkeypatch) -> None:
    monkeypatch.setenv("FILE_SECURITY_CLAMAV_ENABLED", "false")

    assert load_settings().clamav_enabled is False


def test_invalid_clamav_flag_is_rejected(monkeypatch) -> None:
    monkeypatch.setenv("FILE_SECURITY_CLAMAV_ENABLED", "invalid")

    with pytest.raises(ValueError, match="FILE_SECURITY_CLAMAV_ENABLED"):
        load_settings()


def test_root_path_is_normalized(monkeypatch) -> None:
    monkeypatch.setenv("FILE_SECURITY_ROOT_PATH", "/file-security/")

    assert load_settings().root_path == "/file-security"


def test_invalid_root_path_is_rejected(monkeypatch) -> None:
    monkeypatch.setenv("FILE_SECURITY_ROOT_PATH", "file-security")

    with pytest.raises(ValueError, match="FILE_SECURITY_ROOT_PATH"):
        load_settings()
