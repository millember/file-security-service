import tempfile
from contextlib import contextmanager
from pathlib import Path

import clamd

from file_security.application.ports.inspection import MalwareScannerPort
from file_security.application.services.api_key_authentication_service import (
    ApiKeyAuthenticationService,
)
from file_security.application.services.api_key_service import ApiKeyService
from file_security.application.services.cached_inspection_service import CachedInspectionService
from file_security.application.use_cases.authenticate_api_key import AuthenticateApiKeyUseCase
from file_security.application.use_cases.credentials.create_api_key import CreateApiKeyUseCase
from file_security.application.use_cases.credentials.list_api_keys import ListApiKeysUseCase
from file_security.application.use_cases.credentials.revoke_api_key import RevokeApiKeyUseCase
from file_security.application.use_cases.credentials.rotate_api_key import RotateApiKeyUseCase
from file_security.application.use_cases.inspect_file import InspectFileUseCase
from file_security.domain.errors import MalwareDetectedError
from file_security.infrastructure.api_key_hasher import ApiKeyHasher
from file_security.infrastructure.clamav import ClamAVScanner, DisabledScanner
from file_security.infrastructure.config import Settings
from file_security.infrastructure.detector_adapter import LocalFormatDetector
from file_security.infrastructure.files import LocalUploadStore
from file_security.infrastructure.inspection_metrics import MeasuredInspection
from file_security.infrastructure.parser_adapter import LocalParser
from file_security.infrastructure.persistence.database import SessionLocal
from file_security.infrastructure.persistence.repositories.audit import SqlAuditRepository
from file_security.infrastructure.persistence.repositories.verdicts import SqlVerdictRepository
from file_security.infrastructure.persistence.unit_of_work import SqlUnitOfWork
from file_security.infrastructure.secret_generator import TokenUrlSafeSecretGenerator
from file_security.infrastructure.system_clock import SystemClock


class ApplicationContainer:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.clock = SystemClock()
        self.detector = LocalFormatDetector()
        self.parser = LocalParser()
        self.hasher = ApiKeyHasher()
        self.secret_generator = TokenUrlSafeSecretGenerator()
        self.upload_store = LocalUploadStore(Path(tempfile.gettempdir()) / "file-security-v13")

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
    def inspect_file(self):
        with SessionLocal() as session:
            use_case = InspectFileUseCase(
                upload_store=self.upload_store,
                detector=self.detector,
                inspection_service=CachedInspectionService(
                    self.parser,
                    self.scanner,
                    SqlVerdictRepository(session),
                    SqlAuditRepository(session),
                    self.settings.policy_version,
                ),
            )
            try:
                yield MeasuredInspection(use_case)
                session.commit()
            except MalwareDetectedError:
                session.commit()
                raise
            except Exception:
                session.rollback()
                raise
