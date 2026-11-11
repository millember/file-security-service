import subprocess
import sys
import tomllib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT_PATH = PROJECT_ROOT / "pyproject.toml"


def _get_config() -> dict:
    with PYPROJECT_PATH.open("rb") as file:
        data = tomllib.load(file)

    return data["tool"]["file-security"]


def lint() -> None:
    subprocess.run(
        ["ruff", "check", "."],
        cwd=PROJECT_ROOT,
        check=True,
    )


def test() -> None:
    subprocess.run(
        ["pytest", *sys.argv[1:]],
        cwd=PROJECT_ROOT,
        check=True,
    )


def dev() -> None:
    config = _get_config()

    host = config.get("host", "0.0.0.0")
    port = config.get("port", 8001)
    reload_enabled = config.get("reload", True)

    command = [
        "uvicorn",
        "file_security.main:app",
        "--host",
        str(host),
        "--port",
        str(port),
    ]

    if reload_enabled:
        command.append("--reload")

    subprocess.run(
        command,
        cwd=PROJECT_ROOT,
        check=True,
    )


def bootstrap_admin() -> None:
    from file_security.composition.container import ApplicationContainer
    from file_security.domain.enums import ApiKeyEnvironment
    from file_security.domain.scopes import ApiScope
    from file_security.infrastructure.config import load_settings

    container = ApplicationContainer(load_settings())
    created = container.create_api_key().execute(
        project_code="file-security-admin",
        project_name="File Security Admin",
        name="bootstrap-admin",
        environment=ApiKeyEnvironment.LIVE.value,
        scopes=frozenset(
            {
                ApiScope.ADMIN_API_KEYS_READ.value,
                ApiScope.ADMIN_API_KEYS_CREATE.value,
                ApiScope.ADMIN_API_KEYS_ROTATE.value,
                ApiScope.ADMIN_API_KEYS_REVOKE.value,
                ApiScope.FILE_INSPECT.value,
            }
        ),
    )
    print(created.secret)
