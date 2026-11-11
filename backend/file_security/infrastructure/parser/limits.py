from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ParserResourceLimits:
    cpu_seconds: int = 5
    address_space_bytes: int = 512 * 1024 * 1024
    max_open_files: int = 64
    max_output_file_bytes: int = 128 * 1024 * 1024

    def __post_init__(self) -> None:
        if (
            min(
                self.cpu_seconds,
                self.address_space_bytes,
                self.max_open_files,
                self.max_output_file_bytes,
            )
            < 1
        ):
            raise ValueError("parser resource limits must be >= 1")


def apply_resource_limits(limits: ParserResourceLimits) -> None:
    import resource

    for resource_id, requested in (
        (resource.RLIMIT_CPU, limits.cpu_seconds),
        (resource.RLIMIT_AS, limits.address_space_bytes),
        (resource.RLIMIT_NOFILE, limits.max_open_files),
        (resource.RLIMIT_FSIZE, limits.max_output_file_bytes),
        (resource.RLIMIT_CORE, 0),
    ):
        _, inherited_hard = resource.getrlimit(resource_id)
        effective = (
            requested
            if inherited_hard == resource.RLIM_INFINITY
            else min(requested, inherited_hard)
        )
        resource.setrlimit(resource_id, (effective, effective))
