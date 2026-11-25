import ast
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_ROOT = PROJECT_ROOT / "file_security"


def imports_from(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imports: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module)
    return imports


def python_files(folder: str):
    yield from (PACKAGE_ROOT / folder).rglob("*.py")


def test_application_does_not_import_infrastructure() -> None:
    offenders: list[str] = []
    for path in python_files("application"):
        if any(module.startswith("file_security.infrastructure") for module in imports_from(path)):
            offenders.append(str(path.relative_to(PROJECT_ROOT)))

    assert offenders == []


def test_domain_does_not_import_outer_layers() -> None:
    forbidden = (
        "file_security.application",
        "file_security.infrastructure",
        "file_security.presentation",
    )
    offenders: list[str] = []

    for path in python_files("domain"):
        if any(module.startswith(forbidden) for module in imports_from(path)):
            offenders.append(str(path.relative_to(PROJECT_ROOT)))

    assert offenders == []


def test_presentation_does_not_import_concrete_infrastructure() -> None:
    assert not [
        str(path)
        for path in python_files("presentation")
        if any(module.startswith("file_security.infrastructure") for module in imports_from(path))
    ]


def test_repositories_do_not_commit() -> None:
    for path in (PACKAGE_ROOT / "infrastructure/persistence/repositories").glob("*.py"):
        tree = ast.parse(path.read_text())
        assert not any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "commit"
            for node in ast.walk(tree)
        ), path


def test_inner_layers_do_not_import_frameworks() -> None:
    forbidden = {
        "domain": {"fastapi", "starlette", "sqlalchemy", "pydantic"},
        "application": {"fastapi", "starlette", "sqlalchemy", "pydantic"},
        "presentation": {"sqlalchemy"},
    }
    for layer, roots in forbidden.items():
        assert not [
            str(path.relative_to(PROJECT_ROOT))
            for path in python_files(layer)
            if any(name.split(".", 1)[0] in roots for name in imports_from(path))
        ]


def test_legacy_paths_are_absent() -> None:
    forbidden = (
        "application/use_case",
        "application/ports.py",
        "application/dto.py",
        "presentation/routes.py",
        "composition.py",
        "infrastructure/persistence/verdict_repository.py",
    )
    assert not [name for name in forbidden if (PACKAGE_ROOT / name).exists()]
