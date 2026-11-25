from collections.abc import Iterator
from contextlib import contextmanager
from threading import BoundedSemaphore

from file_security.domain.errors import InspectionUnavailableError


class InspectionCapacityService:
    def __init__(self, limit: int) -> None:
        self._slots = BoundedSemaphore(limit)

    @contextmanager
    def slot(self) -> Iterator[None]:
        if not self._slots.acquire(timeout=1):
            raise InspectionUnavailableError(reason="inspection capacity exhausted")
        try:
            yield
        finally:
            self._slots.release()
