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
