import pytest

from file_security.main import create_app
from tests.fakes import MemoryState


@pytest.fixture
def memory_uow_factory():
    return MemoryState().uow


@pytest.fixture
def managed_app(tmp_path):
    app = create_app()
    state = MemoryState()
    app.state.container.uow = state.uow
    from file_security.infrastructure.files import LocalUploadStore

    app.state.container.upload_store = LocalUploadStore(tmp_path)
    return app, state
