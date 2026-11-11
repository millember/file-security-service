from file_security.domain.enums import InspectionMode, UploadProfile
from file_security.domain.errors import InspectionModeNotAllowedError
from file_security.domain.inspection_policy import InspectionPolicy


class InspectionPolicyService:
    def resolve(
        self,
        *,
        profile: UploadProfile,
        requested: InspectionMode,
    ) -> InspectionPolicy:
        if requested is InspectionMode.FORMAT_ONLY:
            return InspectionPolicy(
                mode=requested,
                detect_format=True,
                inspect_structure=False,
                scan_original=False,
                normalize_image=False,
                scan_output=False,
                use_cache=False,
            )

        if requested is InspectionMode.STRUCTURE_ONLY:
            return InspectionPolicy(
                mode=requested,
                detect_format=True,
                inspect_structure=True,
                scan_original=False,
                normalize_image=False,
                scan_output=False,
                use_cache=False,
            )

        if requested is InspectionMode.ANTIVIRUS_ONLY:
            return InspectionPolicy(
                mode=requested,
                detect_format=False,
                inspect_structure=False,
                scan_original=True,
                normalize_image=False,
                scan_output=False,
                use_cache=False,
            )

        if requested is InspectionMode.STRUCTURE_AND_ANTIVIRUS:
            return InspectionPolicy(
                mode=requested,
                detect_format=True,
                inspect_structure=True,
                scan_original=True,
                normalize_image=False,
                scan_output=False,
                use_cache=True,
            )

        if requested is InspectionMode.IMAGE_NORMALIZE:
            if profile is not UploadProfile.PHOTO:
                raise InspectionModeNotAllowedError(reason="image_normalize requires photo profile")
            return InspectionPolicy(
                mode=requested,
                detect_format=True,
                inspect_structure=True,
                scan_original=False,
                normalize_image=True,
                scan_output=False,
                use_cache=False,
            )

        normalize_image = profile is UploadProfile.PHOTO
        return InspectionPolicy(
            mode=InspectionMode.FULL,
            detect_format=True,
            inspect_structure=True,
            scan_original=True,
            normalize_image=normalize_image,
            scan_output=normalize_image,
            use_cache=True,
        )
