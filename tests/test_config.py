"""Tests for FileSecurityConfig and SecurityLimits."""

from typing import Any

import pytest

from safeuploads.config import FileSecurityConfig, SecurityLimits
from safeuploads.exceptions import (
    ConfigValidationIssue,
    FileSecurityConfigurationError,
)
from safeuploads.utils import allowed_extensions


class TestSecurityLimits:
    """Test suite for SecurityLimits dataclass."""

    def test_default_initialization(self):
        """Test SecurityLimits with default values."""
        limits = SecurityLimits()

        assert limits.max_image_size == 20 * 1024 * 1024
        assert limits.max_image_pixels == 89_478_485
        assert limits.max_zip_size == 500 * 1024 * 1024
        assert limits.max_compression_ratio == 100
        assert limits.max_uncompressed_size == 1024 * 1024 * 1024
        assert limits.max_individual_file_size == 500 * 1024 * 1024
        assert limits.max_zip_entries == 10000
        assert limits.zip_analysis_timeout == 5.0
        assert limits.max_zip_depth == 10
        assert limits.max_filename_length == 255
        assert limits.max_path_length == 1024
        assert limits.allow_nested_archives is False
        assert limits.nested_archive_patterns is None
        assert limits.allow_symlinks is False
        assert limits.allow_absolute_paths is False
        assert limits.scan_zip_content is True

    def test_custom_initialization(self):
        """Test SecurityLimits with custom values."""
        limits = SecurityLimits(
            max_image_size=10 * 1024 * 1024,
            max_zip_size=100 * 1024 * 1024,
            max_compression_ratio=50,
            max_zip_entries=1000,
            allow_nested_archives=True,
        )

        assert limits.max_image_size == 10 * 1024 * 1024
        assert limits.max_zip_size == 100 * 1024 * 1024
        assert limits.max_compression_ratio == 50
        assert limits.max_zip_entries == 1000
        assert limits.allow_nested_archives is True

    def test_boolean_flags(self):
        """Test all boolean configuration flags."""
        limits = SecurityLimits(
            allow_nested_archives=True,
            allow_symlinks=True,
            allow_absolute_paths=True,
            scan_zip_content=False,
        )

        assert limits.allow_nested_archives is True
        assert limits.allow_symlinks is True
        assert limits.allow_absolute_paths is True
        assert limits.scan_zip_content is False


_TYPE_MAPS = [
    "ALLOWED_IMAGE_TYPES",
    "ALLOWED_ZIP_TYPES",
    "ALLOWED_ACTIVITY_TYPES",
    "ALLOWED_GZIP_TYPES",
    "ALLOWED_PDF_TYPES",
]


class TestFileSecurityConfig:
    """Test suite for FileSecurityConfig class."""

    def test_default_configuration(self):
        """Test FileSecurityConfig with defaults."""
        config = FileSecurityConfig()

        assert isinstance(config.limits, SecurityLimits)
        assert len(config.ALLOWED_IMAGE_TYPES) > 0
        assert len(config.ALLOWED_ZIP_TYPES) > 0

    def test_allowed_image_types(self):
        """Each image MIME type maps to its own extensions."""
        config = FileSecurityConfig()

        assert dict(config.ALLOWED_IMAGE_TYPES) == {
            "image/jpeg": frozenset({".jpg", ".jpeg"}),
            "image/png": frozenset({".png"}),
            "image/webp": frozenset({".webp"}),
            "image/heic": frozenset({".heic", ".heif"}),
            "image/heif": frozenset({".heic", ".heif"}),
        }

    def test_allowed_zip_types(self):
        """ZIP MIME types map to .zip."""
        config = FileSecurityConfig()

        assert dict(config.ALLOWED_ZIP_TYPES) == {
            "application/zip": frozenset({".zip"}),
            "application/x-zip-compressed": frozenset({".zip"}),
            "multipart/x-zip": frozenset({".zip"}),
        }

    def test_allowed_activity_types(self):
        """XML types map to .gpx/.tcx and binary to .fit."""
        config = FileSecurityConfig()
        xml = frozenset({".gpx", ".tcx"})

        assert dict(config.ALLOWED_ACTIVITY_TYPES) == {
            "application/gpx+xml": xml,
            "application/xml": xml,
            "text/xml": xml,
            "text/plain": xml,
            "application/octet-stream": frozenset({".fit"}),
        }

    def test_allowed_gzip_types(self):
        """gzip MIME types map to .gz."""
        config = FileSecurityConfig()

        assert dict(config.ALLOWED_GZIP_TYPES) == {
            "application/gzip": frozenset({".gz"}),
            "application/x-gzip": frozenset({".gz"}),
        }

    def test_allowed_pdf_types(self):
        """The PDF MIME type maps to .pdf."""
        config = FileSecurityConfig()

        assert dict(config.ALLOWED_PDF_TYPES) == {
            "application/pdf": frozenset({".pdf"}),
        }

    def test_blocked_pdf_names(self):
        """Active content, embedded files and remote actions are blocked."""
        assert (
            frozenset(
                {
                    "JS",
                    "JavaScript",
                    "Launch",
                    "EmbeddedFile",
                    "EmbeddedFiles",
                    "EF",
                    "FileAttachment",
                    "RichMedia",
                    "XFA",
                    "SubmitForm",
                    "ImportData",
                    "GoToR",
                    "GoToE",
                }
            )
            == FileSecurityConfig.BLOCKED_PDF_NAMES
        )

    def test_pdf_limit_defaults(self):
        """PDF uploads default to 50 MB, decoded streams to 200 MB."""
        limits = SecurityLimits()

        assert limits.max_pdf_size == 50 * 1024 * 1024
        assert limits.max_pdf_uncompressed_size == 200 * 1024 * 1024

    def test_blocked_extensions_generated(self):
        """Test that blocked extensions are generated from enums."""
        config = FileSecurityConfig()
        blocked = config.BLOCKED_EXTENSIONS

        # Should contain various dangerous extensions
        assert ".exe" in blocked
        assert ".bat" in blocked
        assert ".sh" in blocked
        assert ".dll" in blocked
        assert ".vbs" in blocked

    def test_compound_blocked_extensions_generated(self):
        """Test that compound blocked extensions are generated."""
        config = FileSecurityConfig()
        compound = config.COMPOUND_BLOCKED_EXTENSIONS

        # Should contain compound extensions
        assert ".tar.gz" in compound
        assert ".user.js" in compound

    def test_dangerous_unicode_chars_generated(self):
        """Test that dangerous Unicode characters are generated."""
        config = FileSecurityConfig()
        dangerous = config.DANGEROUS_UNICODE_CHARS

        # Should contain various dangerous Unicode characters (as integers)
        assert len(dangerous) > 0
        # Contains bidirectional override characters (as int values)
        assert 0x202E in dangerous or 0x202D in dangerous or 8206 in dangerous

    def test_windows_reserved_names_generated(self):
        """Test that Windows reserved names are generated."""
        config = FileSecurityConfig()
        reserved = config.WINDOWS_RESERVED_NAMES

        # Should contain Windows device names
        assert "con" in reserved
        assert "prn" in reserved
        assert "aux" in reserved
        assert "nul" in reserved
        assert "com1" in reserved
        assert "lpt1" in reserved


class TestConfigurationValidation:
    """Test suite for configuration validation."""

    def test_valid_default_configuration(self):
        """Test that default configuration passes validation."""
        errors = FileSecurityConfig.validate_configuration()

        # Default config should have no critical errors
        critical_errors = [e for e in errors if e.severity == "error"]
        assert len(critical_errors) == 0

    def test_validate_and_report_success(self):
        """Test validate_and_report with valid configuration."""
        # Should not raise with valid default configuration
        try:
            FileSecurityConfig.validate_and_report(strict=False)
        except FileSecurityConfigurationError:
            pytest.fail("Should not raise for valid configuration")

    def test_config_validation_error_attributes(self):
        """Test ConfigValidationIssue attributes."""
        error = ConfigValidationIssue(
            error_type="test_error",
            message="Test message",
            severity="error",
            component="test_component",
            recommendation="Test recommendation",
        )

        assert error.error_type == "test_error"
        assert error.message == "Test message"
        assert error.severity == "error"
        assert error.component == "test_component"
        assert error.recommendation == "Test recommendation"

    def test_config_validation_error_string_representation(self):
        """Test ConfigValidationIssue string representation."""
        error = ConfigValidationIssue(
            error_type="test_error",
            message="Test message",
            severity="error",
            component="test_component",
        )

        error_str = str(error)
        assert "test_error" in error_str
        assert "Test message" in error_str

    def test_custom_limits_configuration(self):
        """Test configuration with completely custom limits."""
        custom_limits = SecurityLimits(
            max_image_size=5 * 1024 * 1024,
            max_zip_size=50 * 1024 * 1024,
            max_compression_ratio=50,
            max_uncompressed_size=100 * 1024 * 1024,
            max_zip_entries=1000,
            zip_analysis_timeout=10.0,
            max_zip_depth=5,
            allow_nested_archives=True,
            scan_zip_content=False,
        )

        config = FileSecurityConfig()
        config.limits = custom_limits

        # Verify custom settings
        assert config.limits.max_image_size == 5 * 1024 * 1024
        assert config.limits.max_zip_entries == 1000
        assert config.limits.allow_nested_archives is True
        assert config.limits.scan_zip_content is False

    def test_limits_can_be_modified(self):
        """Test that SecurityLimits can be modified after creation."""
        limits = SecurityLimits()

        # Modify limits
        limits.max_image_size = 30 * 1024 * 1024
        limits.allow_symlinks = True

        assert limits.max_image_size == 30 * 1024 * 1024
        assert limits.allow_symlinks is True

    def test_config_class_attributes_accessible(self):
        """Test that class-level attributes are accessible."""
        # Can access without instantiation
        assert hasattr(FileSecurityConfig, "ALLOWED_IMAGE_TYPES")
        assert hasattr(FileSecurityConfig, "BLOCKED_EXTENSIONS")
        assert hasattr(FileSecurityConfig, "WINDOWS_RESERVED_NAMES")

    def test_multiple_config_instances_independent(self):
        """Test that multiple config instances are independent."""
        config1 = FileSecurityConfig()
        config2 = FileSecurityConfig()

        # Modify one
        config1.limits = SecurityLimits(max_image_size=10 * 1024 * 1024)

        # Other should retain defaults
        assert config2.limits.max_image_size == 20 * 1024 * 1024

    def test_security_limits_immutability_via_dataclass(self):
        """Test SecurityLimits dataclass behavior."""
        limits = SecurityLimits()

        # Should be able to create new instance with different values
        limits2 = SecurityLimits(max_image_size=10 * 1024 * 1024)

        # Original unchanged
        assert limits.max_image_size == 20 * 1024 * 1024
        assert limits2.max_image_size == 10 * 1024 * 1024

    def test_config_validation_returns_list(self):
        """Test that validation returns a list."""
        errors = FileSecurityConfig.validate_configuration()
        assert isinstance(errors, list)

    def test_file_security_configuration_error_with_errors(self):
        """Test FileSecurityConfigurationError with error list."""
        error1 = ConfigValidationIssue(
            error_type="test1",
            message="Error 1",
            severity="error",
            component="test",
        )
        error2 = ConfigValidationIssue(
            error_type="test2",
            message="Error 2",
            severity="warning",
            component="test",
        )

        exc = FileSecurityConfigurationError(errors=[error1, error2])

        assert exc.errors is not None
        assert len(exc.errors) == 2
        assert exc.errors[0].error_type == "test1"
        assert exc.errors[1].error_type == "test2"

    def test_allowed_sets_not_empty_by_default(self):
        """Test that all allowed sets have default values."""
        for name in _TYPE_MAPS:
            types = getattr(FileSecurityConfig, name)
            assert len(types) > 0
            assert all(len(exts) > 0 for exts in types.values())

    def test_blocked_sets_not_empty_by_default(self):
        """Test that blocked extension sets are populated."""
        assert len(FileSecurityConfig.BLOCKED_EXTENSIONS) > 0
        assert len(FileSecurityConfig.COMPOUND_BLOCKED_EXTENSIONS) > 0

    def test_reserved_names_lowercase(self):
        """Test that Windows reserved names are lowercase."""
        reserved = FileSecurityConfig.WINDOWS_RESERVED_NAMES

        for name in reserved:
            assert name == name.lower(), (
                f"Reserved name {name} should be lowercase"
            )

    def test_extensions_include_dot(self):
        """Test that extensions include leading dot."""
        for ext in allowed_extensions(FileSecurityConfig.ALLOWED_IMAGE_TYPES):
            assert ext.startswith("."), (
                f"Extension {ext} should start with dot"
            )

        for ext in FileSecurityConfig.BLOCKED_EXTENSIONS:
            assert ext.startswith("."), (
                f"Extension {ext} should start with dot"
            )


class TestConfigInstanceIsolation:
    """Regression tests for shared mutable config state."""

    def test_limits_are_not_shared_between_instances(self):
        """Each instance must own a distinct limits object."""
        a = FileSecurityConfig()
        b = FileSecurityConfig()

        assert a.limits is not b.limits

    def test_limit_mutation_does_not_leak_across_instances(self):
        """Mutating one instance's limits must not affect another."""
        a = FileSecurityConfig()
        b = FileSecurityConfig()

        a.limits.max_image_size = 12345

        assert b.limits.max_image_size == 20 * 1024 * 1024

    def test_limit_mutation_does_not_leak_to_class_default(self):
        """Instance limit mutation must not touch the class default."""
        original = SecurityLimits().max_image_size
        a = FileSecurityConfig()

        a.limits.max_image_size = 999

        assert FileSecurityConfig.limits.max_image_size == original

    @pytest.mark.parametrize("name", _TYPE_MAPS)
    def test_allowed_type_maps_are_immutable(self, name):
        """No MIME type can be added to a built-in allow-list."""
        types = getattr(FileSecurityConfig(), name)

        with pytest.raises(TypeError):
            types["image/evil"] = frozenset({".evil"})

    @pytest.mark.parametrize("name", _TYPE_MAPS)
    def test_allowed_extension_sets_are_immutable(self, name):
        """The extensions of a built-in MIME type are frozensets."""
        for exts in getattr(FileSecurityConfig(), name).values():
            assert isinstance(exts, frozenset)
            with pytest.raises(AttributeError):
                exts.add(".evil")


def _errors_for(**overrides: Any) -> list[ConfigValidationIssue]:
    """
    Validate an instance whose limits carry the given overrides.

    Args:
        **overrides: SecurityLimits field values to override.

    Returns:
        Error-severity issues reported for the instance.
    """
    config = FileSecurityConfig()
    config.limits = SecurityLimits(**overrides)
    return [e for e in config.validate_instance() if e.severity == "error"]


_LIMIT_CASES = [
    # (field, smallest valid value, first invalid value, error_type)
    ("max_activity_file_size", 1, 0, "invalid_size_limit"),
    ("max_gzip_size", 1, 0, "invalid_size_limit"),
    ("max_memory_buffer_size", 1, 0, "invalid_streaming_limit"),
    ("chunk_size", 1, 0, "invalid_streaming_limit"),
    ("max_validation_memory_mb", 1, 0, "invalid_streaming_limit"),
    ("max_validation_time_seconds", 0.001, 0, "invalid_timeout"),
    ("content_scan_max_size", 1, 0, "invalid_streaming_limit"),
    ("max_zip_depth", 0, -1, "invalid_zip_depth"),
    ("max_filename_length", 1, 0, "invalid_name_length"),
    ("max_path_length", 1, 0, "invalid_path_length"),
    ("max_number_files_same_type", 1, 0, "invalid_zip_entries"),
    ("max_total_entries_recursive", 1, 0, "invalid_zip_entries"),
]


class TestLimitRangeValidation:
    """Every numeric limit is range-checked at the boundary."""

    @pytest.mark.parametrize(
        ("field", "valid", "invalid", "kind"), _LIMIT_CASES
    )
    def test_smallest_valid_value_is_accepted(
        self, field, valid, invalid, kind
    ):
        """The smallest valid value raises no error-severity issue."""
        assert _errors_for(**{field: valid}) == []

    @pytest.mark.parametrize(
        ("field", "valid", "invalid", "kind"), _LIMIT_CASES
    )
    def test_first_invalid_value_is_rejected(
        self, field, valid, invalid, kind
    ):
        """The first invalid value is reported with its error_type."""
        errors = _errors_for(**{field: invalid})

        assert [e.error_type for e in errors] == [kind]
        assert field in errors[0].message

    @pytest.mark.parametrize("value", [float("nan"), float("inf")])
    @pytest.mark.parametrize(
        "field", ["max_validation_time_seconds", "zip_analysis_timeout"]
    )
    def test_non_finite_timeout_is_rejected(self, field, value):
        """NaN and infinity never count as a usable timeout."""
        errors = _errors_for(**{field: value})

        assert [e.error_type for e in errors] == ["invalid_timeout"]


class TestNestedArchiveScanDependency:
    """Nested archives need ZIP content scanning to be inspected."""

    def test_nested_without_scan_is_reported(self):
        """allow_nested_archives without scan_zip_content is an error."""
        errors = _errors_for(
            allow_nested_archives=True, scan_zip_content=False
        )

        assert [e.error_type for e in errors] == [
            "nested_archives_require_scan"
        ]
        assert errors[0].severity == "error"
        assert "scan_zip_content" in errors[0].message

    def test_nested_with_scan_is_accepted(self):
        """Nested archives with scanning enabled are valid."""
        assert (
            _errors_for(allow_nested_archives=True, scan_zip_content=True)
            == []
        )

    def test_no_nested_without_scan_is_accepted(self):
        """Disabling both nested archives and scanning is valid."""
        assert (
            _errors_for(allow_nested_archives=False, scan_zip_content=False)
            == []
        )

    def test_default_configuration_reports_nothing(self):
        """The default configuration reports no issue."""
        assert FileSecurityConfig().validate_instance() == []

    def test_type_error_suppresses_cross_field_check(self):
        """A wrongly typed limit is reported before the dependency."""
        errors = _errors_for(
            allow_nested_archives=True,
            scan_zip_content=False,
            max_image_size="big",
        )

        assert "nested_archives_require_scan" not in [
            e.error_type for e in errors
        ]


class TestNestedArchivePatterns:
    """Patterns that cannot select an archive are errors."""

    @pytest.mark.parametrize(
        ("nested", "patterns", "expected"),
        [
            (True, None, []),
            (False, None, []),
            (True, ("a/*.zip", "b.zip"), []),
            (
                False,
                ("*.zip",),
                ["nested_patterns_require_nested_archives"],
            ),
            (True, (), ["empty_nested_archive_patterns"]),
            (
                True,
                ("a/*.zip", "a\\*.zip"),
                ["invalid_nested_archive_pattern"],
            ),
        ],
    )
    def test_patterns(self, nested, patterns, expected):
        """Each invalid pattern setting yields its own error."""
        errors = _errors_for(
            allow_nested_archives=nested, nested_archive_patterns=patterns
        )

        assert [e.error_type for e in errors] == expected


class TestLimitTypeValidation:
    """Wrongly typed limits are reported without raising."""

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("chunk_size", "64"),
            ("chunk_size", True),
            ("chunk_size", 64.0),
            ("max_image_size", None),
            ("max_validation_time_seconds", "30"),
            ("max_validation_time_seconds", True),
            ("zip_analysis_timeout", False),
            ("allow_symlinks", 1),
            ("enable_audit_logging", "yes"),
            ("nested_archive_patterns", "*"),
            ("nested_archive_patterns", ["*.zip"]),
            ("nested_archive_patterns", ("*.zip", "")),
            ("nested_archive_patterns", ("*.zip", 1)),
            ("nested_archive_patterns", 1),
        ],
    )
    def test_wrong_type_is_reported(self, field, value):
        """A wrong-typed field yields an invalid_limit_type error."""
        errors = _errors_for(**{field: value})

        assert [e.error_type for e in errors] == ["invalid_limit_type"]
        assert field in errors[0].message

    def test_int_accepted_for_float_field(self):
        """Integer seconds are valid for timeout fields."""
        assert _errors_for(max_validation_time_seconds=30) == []

    def test_several_wrong_types_all_reported(self):
        """Each wrong-typed field produces its own error."""
        errors = _errors_for(chunk_size="64", max_zip_size=True)

        assert len(errors) == 2
        assert {e.error_type for e in errors} == {"invalid_limit_type"}

    def test_default_config_reports_no_issues(self):
        """The default configuration reports nothing at all."""
        assert FileSecurityConfig().validate_instance() == []


_BLOCK_SETS = ["BLOCKED_EXTENSIONS", "COMPOUND_BLOCKED_EXTENSIONS"]


def _issue_types(**overrides: Any) -> list[str]:
    """
    Validate a FileSecurityConfig subclass with class overrides.

    Args:
        **overrides: Class attributes to override.

    Returns:
        error_type of every issue reported.
    """
    config_cls = type("Cfg", (FileSecurityConfig,), overrides)
    return [e.error_type for e in config_cls().validate_instance()]


def _with_extensions(name: str, exts: frozenset[str]) -> dict[str, Any]:
    """
    Build an override giving a type map's first MIME type ``exts``.

    Args:
        name: Name of the allowed-types mapping to override.
        exts: Extensions for the mapping's first MIME type.

    Returns:
        Keyword overrides for ``_issue_types``.
    """
    types = dict(getattr(FileSecurityConfig, name))
    types[next(iter(types))] = exts
    return {name: types}


class TestAllowListValidation:
    """Every allowed-types mapping gets the same checks."""

    @pytest.mark.parametrize("name", _TYPE_MAPS)
    def test_empty_type_map_rejected(self, name):
        """An empty allowed-types mapping is an error."""
        assert _issue_types(**{name: {}}) == ["empty_mime_set"]

    @pytest.mark.parametrize("name", _TYPE_MAPS)
    def test_mime_without_extensions_rejected(self, name):
        """A MIME type with no extension can never be accepted."""
        assert _issue_types(**_with_extensions(name, frozenset())) == [
            "empty_extension_set"
        ]

    @pytest.mark.parametrize("name", _TYPE_MAPS)
    def test_extension_without_dot_rejected(self, name):
        """An extension without a leading dot is an error."""
        override = _with_extensions(name, frozenset({"abc"}))

        assert _issue_types(**override) == ["invalid_extension_format"]

    @pytest.mark.parametrize("name", _TYPE_MAPS)
    def test_blocked_extension_conflict_rejected(self, name):
        """An allowed extension that is also blocked is an error."""
        override = _with_extensions(name, frozenset({".exe"}))

        assert _issue_types(**override) == ["extension_conflict"]

    @pytest.mark.parametrize("name", _TYPE_MAPS)
    def test_uppercase_allowed_extension_rejected(self, name):
        """Filenames are lowercased, so an uppercase entry is dead."""
        override = _with_extensions(name, frozenset({".ABC"}))

        assert _issue_types(**override) == ["uppercase_extension"]

    @pytest.mark.parametrize("name", _BLOCK_SETS)
    def test_uppercase_blocked_extension_rejected(self, name):
        """An uppercase block-list entry is dead as well."""
        value = frozenset(getattr(FileSecurityConfig, name) | {".ABC"})

        assert _issue_types(**{name: value}) == ["uppercase_extension"]

    @pytest.mark.parametrize("name", _TYPE_MAPS)
    def test_default_allowed_extensions_are_lowercase(self, name):
        """No built-in allowed extension contains uppercase."""
        for ext in allowed_extensions(getattr(FileSecurityConfig, name)):
            assert ext == ext.lower()

    @pytest.mark.parametrize("name", _BLOCK_SETS)
    def test_default_blocked_extensions_are_lowercase(self, name):
        """No built-in blocked extension contains uppercase."""
        for ext in getattr(FileSecurityConfig, name):
            assert ext == ext.lower()

    def test_non_image_mime_in_image_map_warns(self):
        """A non-image MIME type in the image mapping is a warning."""
        types = {"text/csv": frozenset({".csv"})}

        assert _issue_types(ALLOWED_IMAGE_TYPES=types) == [
            "invalid_image_mime"
        ]

    def test_mime_in_two_categories_warns(self):
        """A MIME type allowed in two categories is a warning."""
        types = {
            **FileSecurityConfig.ALLOWED_IMAGE_TYPES,
            "application/zip": frozenset({".jpg"}),
        }

        assert _issue_types(ALLOWED_IMAGE_TYPES=types) == [
            "invalid_image_mime",
            "duplicate_mime_types",
        ]
