from pathlib import Path

import pytest

from ce2t.application.runtime_context import RuntimeContext
from ce2t.config.settings import Settings
from ce2t.exceptions import ConfigurationError


def test_sensitive_options_cannot_enter_context(tmp_path: Path) -> None:
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    try:
        with pytest.raises(ConfigurationError):
            context.set_option("PASSWORD", "do-not-store")
        assert "do-not-store" not in repr(context.__dict__)
    finally:
        context.close()


def test_connection_requires_explicit_verified_ldaps_settings(tmp_path: Path) -> None:
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    try:
        context.set_option("TARGET", "192.0.2.10")
        context.set_option("SERVER_NAME", "dc.example.test")
        context.set_option("DOMAIN", "example.test")
        settings = context.connection_settings()
        assert settings.use_ldaps
        assert settings.verify_tls
    finally:
        context.close()


def test_use_ldaps_can_be_explicitly_disabled(tmp_path: Path) -> None:
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    try:
        context.set_option("TARGET", "192.0.2.10")
        context.set_option("DOMAIN", "example.test")
        context.set_option("USE_LDAPS", "false")
        settings = context.connection_settings()
        settings.validate()
        assert not settings.use_ldaps
    finally:
        context.close()


def test_use_ldaps_rejects_non_boolean_values(tmp_path: Path) -> None:
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    try:
        context.set_option("USE_LDAPS", "sometimes")
        with pytest.raises(ConfigurationError, match="USE_LDAPS must be true or false"):
            context.connection_settings()
    finally:
        context.close()
