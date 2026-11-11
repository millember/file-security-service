import math
from threading import BoundedSemaphore

from file_security.domain.errors import InspectionUnavailableError


class ParserCapacity:
    def __init__(self, max_processes: int) -> None:
        if max_processes < 1:
            raise ValueError("max_processes must be >= 1")
        self._semaphore = BoundedSemaphore(max_processes)

    def acquire(self, timeout: float) -> None:
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("capacity timeout must be finite and >= 0")
        if not self._semaphore.acquire(timeout=timeout):
            raise InspectionUnavailableError(reason="parser capacity exhausted")

    def release(self) -> None:
        self._semaphore.release()
