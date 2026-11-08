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
        context.set_option("DC_IP", "192.0.2.10")
        context.set_option("DC_HOST_NAME", "dc.example.test")
        context.set_option("DOMAIN", "example.test")
        settings = context.connection_settings()
        assert settings.use_ldaps
        assert settings.verify_tls
    finally:
        context.close()


def test_use_ldaps_can_be_explicitly_disabled(tmp_path: Path) -> None:
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    try:
        context.set_option("DC_IP", "192.0.2.10")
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


class _ConnectedSession:
    connected = True
    identity = ("lab.example", "operator")

    def disconnect(self) -> None:
        pass


def test_session_domain_derived_at_connect_is_used_until_domain_is_changed(
    tmp_path: Path,
) -> None:
    context = RuntimeContext(Settings(workspace_root=tmp_path), session_manager=_ConnectedSession())
    try:
        context.set_option("USERNAME", "Operator")
        assert context.validate_session_identity() == "lab.example"
        context.set_option("DOMAIN", "LAB.example")
        assert context.validate_session_identity() == "lab.example"
        context.set_option("DOMAIN", "other.example")
        with pytest.raises(ConfigurationError, match="identity changed"):
            context.validate_session_identity()
    finally:
        context.close()


def test_modules_receive_the_settings_resolved_at_connect(tmp_path: Path, monkeypatch) -> None:
    from test_session_manager import FakeDirectory

    from ce2t.transport.auth import ConnectionSettings, CredentialMaterial

    monkeypatch.setattr("ce2t.application.session_manager.Ldap3DirectoryTransport", FakeDirectory)
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    # The operator gave only a host name; connect derived the address and the domain.
    context.connection_values.update(DC_HOST_NAME="dc.example.test", USERNAME="operator")
    resolved = ConnectionSettings(
        dc_ip="192.0.2.10", dc_host_name="dc.example.test", domain="example.test"
    )
    try:
        context.session_manager.connect(
            resolved, CredentialMaterial("operator", "temporary-secret")
        )
        credentials = context.session_manager.credentials_copy()
        try:
            module_context = context.module_run_context(credentials)
        finally:
            credentials.clear()

        assert module_context.connection == resolved
        context.session_manager.disconnect()
        assert context.session_manager.settings is None
    finally:
        context.close()


@pytest.mark.parametrize("module_name", ["exploit/esc4", "exploit/esc5"])
def test_modules_forwarding_to_cert_request_accept_every_forwarded_option(
    tmp_path: Path, module_name: str
) -> None:
    """A module that forwards options to cert/request must also declare them, or the
    operator cannot set them: forwarding alone never reaches the shell."""
    from ce2t.application.cert_request import FORWARDED_OPTIONS

    context = RuntimeContext(Settings(workspace_root=tmp_path))
    try:
        module = context.select_module(module_name)
        declared = {option.name for option in module.options}
        assert set(FORWARDED_OPTIONS) <= declared
        context.set_option("SID", "S-1-5-21-1-2-3-1105")
        context.set_option("SAN", "csr")
        assert context.module_values["SID"] == "S-1-5-21-1-2-3-1105"
        assert context.module_values["SAN"] == "csr"
    finally:
        context.close()
