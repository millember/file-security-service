from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from functools import partial

from file_security.application.dto.inspection import BatchItemResult, BatchUpload
from file_security.application.dto.request_context import RequestContext
from file_security.application.ports.inspection import UploadStorePort
from file_security.application.ports.workflow import InspectionWorkflow
from file_security.domain.enums import InspectionMode, UploadProfile
from file_security.domain.errors import BatchFileCountError, FileSecurityError


class InspectBatchUseCase:
    def __init__(
        self,
        inspect_one: InspectionWorkflow,
        upload_store: UploadStorePort,
        max_files: int,
        concurrency: int,
    ) -> None:
        self._inspect_one = inspect_one
        self._upload_store = upload_store
        self._max_files = max_files
        self._concurrency = concurrency

    def execute(
        self,
        items: Sequence[BatchUpload],
        *,
        profile: UploadProfile,
        mode: InspectionMode,
        context: RequestContext,
    ) -> tuple[BatchItemResult, ...]:
        if not 1 <= len(items) <= self._max_files:
            raise BatchFileCountError()
        inspect = partial(self._inspect_item, profile=profile, mode=mode, context=context)
        with ThreadPoolExecutor(max_workers=min(len(items), self._concurrency)) as executor:
            return tuple(executor.map(inspect, range(len(items)), items))

    def _inspect_item(
        self,
        index: int,
        item: BatchUpload,
        *,
        profile: UploadProfile,
        mode: InspectionMode,
        context: RequestContext,
    ) -> BatchItemResult:
        try:
            result = self._inspect_one.execute(
                stream=item.stream,
                filename=item.filename,
                profile=profile,
                context=replace(context, request_id=f"{context.request_id}:{index}"),
                requested_mode=mode,
            )
        except FileSecurityError as exc:
            return BatchItemResult(index, False, None, exc.code)
        self._upload_store.cleanup(*result.cleanup_paths)
        return BatchItemResult(index, True, result.file_format, None)
