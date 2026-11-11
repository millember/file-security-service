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


def test_parser_defaults(monkeypatch):
    monkeypatch.delenv("PARSER_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("PARSER_MAX_PROCESSES", raising=False)
    settings = load_settings()
    assert settings.parser_timeout_seconds == 10
    assert settings.parser_max_processes == 4


@pytest.mark.parametrize(
    "name,value",
    [
        ("PARSER_TIMEOUT_SECONDS", "0"),
        ("PARSER_TIMEOUT_SECONDS", "-1"),
        ("PARSER_TIMEOUT_SECONDS", "nan"),
        ("PARSER_TIMEOUT_SECONDS", "inf"),
        ("PARSER_MAX_PROCESSES", "0"),
        ("PARSER_MAX_PROCESSES", "-1"),
        ("PARSER_TIMEOUT_SECONDS", "invalid"),
        ("PARSER_MAX_PROCESSES", "1.5"),
    ],
)
def test_invalid_parser_settings(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        load_settings()
