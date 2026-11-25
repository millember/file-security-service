import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import clamd

from file_security.application.ports.inspection import MalwareScannerPort
from file_security.application.services.api_key_authentication_service import (
    ApiKeyAuthenticationService,
)
from file_security.application.services.api_key_service import ApiKeyService
from file_security.application.services.cached_inspection_service import CachedInspectionService
from file_security.application.services.format_detection_service import FormatDetectionService
from file_security.application.services.inspection_capacity_service import InspectionCapacityService
from file_security.application.services.inspection_policy_service import InspectionPolicyService
from file_security.application.services.malware_scan_service import MalwareScanService
from file_security.application.services.structure_inspection_service import (
    StructureInspectionService,
)
from file_security.application.use_cases.authenticate_api_key import AuthenticateApiKeyUseCase
from file_security.application.use_cases.credentials.create_api_key import CreateApiKeyUseCase
from file_security.application.use_cases.credentials.list_api_keys import ListApiKeysUseCase
from file_security.application.use_cases.credentials.revoke_api_key import RevokeApiKeyUseCase
from file_security.application.use_cases.credentials.rotate_api_key import RotateApiKeyUseCase
from file_security.application.use_cases.detect_format import DetectFormatUseCase
from file_security.application.use_cases.inspect_batch import InspectBatchUseCase
from file_security.application.use_cases.inspect_file import InspectFileUseCase
from file_security.application.use_cases.inspect_structure import InspectStructureUseCase
from file_security.application.use_cases.scan_malware import ScanMalwareUseCase
from file_security.infrastructure.api_key_hasher import ApiKeyHasher
from file_security.infrastructure.clamav import ClamAVScanner, DisabledScanner
from file_security.infrastructure.config import Settings
from file_security.infrastructure.detector_adapter import LocalFormatDetector
from file_security.infrastructure.files import LocalUploadStore
from file_security.infrastructure.inspection_metrics import MeasuredInspection
from file_security.infrastructure.parser.capacity import ParserCapacity
from file_security.infrastructure.parser.runtime import ProcessParserRuntime
from file_security.infrastructure.persistence.unit_of_work import SqlUnitOfWork
from file_security.infrastructure.secret_generator import TokenUrlSafeSecretGenerator
from file_security.infrastructure.system_clock import SystemClock


class ApplicationContainer:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.clock = SystemClock()
        self.inspection_capacity = InspectionCapacityService(settings.inspection_max_concurrent)
        self.parser_capacity = ParserCapacity(settings.parser_max_processes)
        self.parser = ProcessParserRuntime(
            capacity=self.parser_capacity, timeout_seconds=settings.parser_timeout_seconds
        )
        self.detector = LocalFormatDetector(self.parser)
        self.hasher = ApiKeyHasher()
        self.secret_generator = TokenUrlSafeSecretGenerator()
        self.upload_store = LocalUploadStore.for_worker(
            Path(tempfile.gettempdir()) / "file-security-workers"
        )

        self.scanner: MalwareScannerPort
        if settings.clamav_enabled:
            self.scanner = ClamAVScanner(
                clamd.ClamdNetworkSocket(
                    host=settings.clamav_host,
                    port=settings.clamav_port,
                )
            )
        else:
            self.scanner = DisabledScanner()

        self.policy_service = InspectionPolicyService()
        self.format_service = FormatDetectionService(self.detector)
        self.structure_service = StructureInspectionService(
            self.parser, clean=settings.clean_files, optimize=settings.optimize_files
        )
        self.malware_service = MalwareScanService(self.scanner, enabled=settings.clamav_enabled)

        self.api_key_service = ApiKeyService(
            hasher=self.hasher,
            secret_generator=self.secret_generator,
            clock=self.clock,
        )
        self.api_key_authentication_service = ApiKeyAuthenticationService(
            hasher=self.hasher,
            clock=self.clock,
        )

    @staticmethod
    def uow():
        return SqlUnitOfWork()

    def authenticate_api_key(self) -> AuthenticateApiKeyUseCase:
        return AuthenticateApiKeyUseCase(
            uow_factory=self.uow,
            service=self.api_key_authentication_service,
        )

    def create_api_key(self) -> CreateApiKeyUseCase:
        return CreateApiKeyUseCase(
            uow_factory=self.uow,
            service=self.api_key_service,
        )

    def list_api_keys(self) -> ListApiKeysUseCase:
        return ListApiKeysUseCase(
            uow_factory=self.uow,
            service=self.api_key_service,
        )

    def revoke_api_key(self) -> RevokeApiKeyUseCase:
        return RevokeApiKeyUseCase(
            uow_factory=self.uow,
            service=self.api_key_service,
        )

    def rotate_api_key(self) -> RotateApiKeyUseCase:
        return RotateApiKeyUseCase(
            uow_factory=self.uow,
            service=self.api_key_service,
        )

    @contextmanager
    def inspect_file(self) -> Iterator[MeasuredInspection]:
        yield self._inspection_workflow()

    def inspect_batch(self) -> InspectBatchUseCase:
        return InspectBatchUseCase(
            self._inspection_workflow(),
            self.upload_store,
            self.settings.batch_max_files,
            self.settings.batch_max_concurrency,
        )

    def _inspection_workflow(self) -> MeasuredInspection:
        return MeasuredInspection(
            InspectFileUseCase(
                upload_store=self.upload_store,
                policy_service=self.policy_service,
                format_service=self.format_service,
                inspection_service=CachedInspectionService(
                    self.structure_service,
                    self.malware_service,
                    self.uow,
                    self.settings.policy_version,
                    self.clock,
                ),
            ),
            self.inspection_capacity,
        )

    def detect_format(self) -> DetectFormatUseCase:
        return DetectFormatUseCase(self.format_service)

    def scan_malware(self) -> ScanMalwareUseCase:
        return ScanMalwareUseCase(self.malware_service)

    def inspect_structure(self) -> InspectStructureUseCase:
        return InspectStructureUseCase(self.structure_service)
