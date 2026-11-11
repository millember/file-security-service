from dataclasses import dataclass

from file_security.domain.enums import InspectionMode


@dataclass(frozen=True, slots=True)
class InspectionPolicy:
    mode: InspectionMode
    detect_format: bool
    inspect_structure: bool
    scan_original: bool
    normalize_image: bool
    scan_output: bool
    use_cache: bool
