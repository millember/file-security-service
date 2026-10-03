import os
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Settings:
    api_token: str
    clamav_host: str
    clamav_port: int


def load_settings() -> Settings:
    return Settings(
        api_token=os.environ.get(
            "FILE_SECURITY_API_TOKEN",
            "dec-project-token"
        ),
        clamav_host=os.environ.get("CLAMAV_HOST", "127.0.0.1"),
        clamav_port=int(os.environ.get("CLAMAV_PORT", "3310")),
    )
