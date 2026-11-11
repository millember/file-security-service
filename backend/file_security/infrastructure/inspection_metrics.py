from time import monotonic

from file_security.monitoring import INSPECTIONS, INSPECTIONS_SECONDS


class MeasuredInspection:
    def __init__(self, use_case) -> None:
        self._use_case = use_case

    def execute(self, *, stream, filename, profile, project_code):
        started = monotonic()
        try:
            result = self._use_case.execute(
                stream=stream,
                filename=filename,
                profile=profile,
                project_code=project_code,
            )
        except Exception:
            INSPECTIONS.labels(result="rejected", profile=profile.value).inc()
            raise
        else:
            INSPECTIONS.labels(result="accepted", profile=profile.value).inc()
            return result
        finally:
            INSPECTIONS_SECONDS.observe(monotonic() - started)
