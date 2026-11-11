import pytest


def pytest_addoption(parser) -> None:
    group = parser.getgroup("test selection")
    group.addoption(
        "--in",
        "--integration-only",
        action="store_true",
        dest="integration_only",
        help="Run only integration tests",
    )
    group.addoption(
        "--all", action="store_true", dest="run_all", help="Run unit and integration tests"
    )


def pytest_collection_modifyitems(config, items) -> None:
    integration_only = config.getoption("integration_only")
    run_all = config.getoption("run_all")

    if integration_only and run_all:
        raise pytest.UsageError("Use either --in or --all")

    if run_all:
        return

    if integration_only:
        selected = [item for item in items if item.get_closest_marker("integration")]
    else:
        selected = [item for item in items if not item.get_closest_marker("integration")]

    deselected = [item for item in items if item not in selected]
    items[:] = selected
    config.hook.pytest_deselected(items=deselected)
