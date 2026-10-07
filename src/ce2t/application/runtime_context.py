from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ce2t.application.module_registry import ModuleRegistry
from ce2t.application.session_manager import SessionManager
from ce2t.config.settings import Settings
from ce2t.exceptions import ConfigurationError
from ce2t.models import Finding
from ce2t.modules.base import BaseModule, ModuleRunContext
from ce2t.transport.auth import ConnectionSettings, CredentialMaterial
from ce2t.workspace.store import WorkspaceStore

SENSITIVE_OPTION_NAMES = frozenset({"PASSWORD", "HASHES", "NT_HASH", "AES_KEY", "CCACHE"})


DEFAULT_CONNECTION_VALUES: dict[str, str] = {
    "TARGET": "",
    "SERVER_NAME": "",
    "DOMAIN": "",
    "USERNAME": "",
    "AUTH_METHOD": "password",
    "USE_LDAPS": "true",
    "TLS_VERIFY": "true",
    "CA_FILE": "",
    "CA_SERVER_NAME": "",
    "CA_TARGET": "",
    "ESC3_TARGET": "",
}


class RuntimeContext:
    def __init__(
        self,
        settings: Settings,
        session_manager: SessionManager | None = None,
        module_registry: ModuleRegistry | None = None,
        workspace_name: str = "default",
    ) -> None:
        self.settings = settings
        self.session_manager = session_manager or SessionManager()
        self.module_registry = module_registry or ModuleRegistry()
        self.workspace_store = WorkspaceStore(settings.workspace_root)
        self.workspace = self.workspace_store.open(workspace_name)
        self.workspace_name = workspace_name
        self.current_module: BaseModule | None = None
        self.module_values: dict[str, str] = {}
        self.connection_values = DEFAULT_CONNECTION_VALUES.copy()
        self.latest_findings: list[Finding] = self.workspace.active_findings()

    def set_option(self, name: str, value: str) -> None:
        key = name.upper()
        if key in SENSITIVE_OPTION_NAMES:
            raise ConfigurationError(
                f"{key} cannot be set or stored; use the hidden prompt during connect"
            )
        if key in self.connection_values:
            self.connection_values[key] = value
            return
        if self.current_module is None:
            raise ConfigurationError(f"Unknown connection option: {key}")
        known = {option.name for option in self.current_module.options}
        if key not in known:
            raise ConfigurationError(f"Unknown module option: {key}")
        self.module_values[key] = value

    def unset_option(self, name: str) -> None:
        key = name.upper()
        if key in SENSITIVE_OPTION_NAMES:
            raise ConfigurationError(
                f"{key} is not a stored option; credentials belong to the session"
            )
        if key in DEFAULT_CONNECTION_VALUES:
            self.connection_values[key] = DEFAULT_CONNECTION_VALUES[key]
            return
        if self.current_module is None:
            raise ConfigurationError(f"Unknown connection option: {key}")
        if key not in {option.name for option in self.current_module.options}:
            raise ConfigurationError(f"Unknown module option: {key}")
        self.module_values.pop(key, None)

    def connection_settings(self) -> ConnectionSettings:
        use_ldaps = _boolean_option("USE_LDAPS", self.connection_values["USE_LDAPS"])
        verify_tls = _boolean_option("TLS_VERIFY", self.connection_values["TLS_VERIFY"])
        ca_value = self.connection_values["CA_FILE"].strip()
        return ConnectionSettings(
            target=self.connection_values["TARGET"].strip(),
            server_name=self.connection_values["SERVER_NAME"].strip(),
            domain=self.connection_values["DOMAIN"].strip(),
            use_ldaps=use_ldaps,
            verify_tls=verify_tls,
            ca_file=Path(ca_value) if ca_value else None,
            connect_timeout=self.settings.ldap_timeout_seconds,
            page_size=self.settings.ldap_page_size,
        )

    def select_module(self, name: str) -> BaseModule:
        module = self.module_registry.get(name)
        if module is None:
            raise ConfigurationError(f"Unknown module: {name}")
        self.current_module = module
        self.module_values = {}
        return module

    def switch_workspace(self, name: str) -> None:
        replacement = self.workspace_store.open(name)
        self.workspace.close()
        self.workspace = replacement
        self.workspace_name = name
        self.latest_findings = replacement.active_findings()

    def validate_session_identity(self) -> None:
        identity = self.session_manager.identity
        if identity is None or tuple(item.casefold().strip() for item in identity) != (
            self.connection_values["DOMAIN"].casefold().strip(),
            self.connection_values["USERNAME"].casefold().strip(),
        ):
            raise ConfigurationError("Assessment identity changed; reconnect before assessment")

    def module_run_context(
        self,
        credentials: CredentialMaterial,
        progress: Callable[[str], None] = lambda _: None,
    ) -> ModuleRunContext:
        self.validate_session_identity()
        return ModuleRunContext(
            directory=self.session_manager.directory,
            domain=self.connection_values["DOMAIN"],
            username=self.connection_values["USERNAME"],
            workspace=self.workspace,
            credentials=credentials,
            target_user=self.connection_values["ESC3_TARGET"].strip(),
            ca_server=self.connection_values["CA_SERVER_NAME"].strip(),
            ca_address=self.connection_values["CA_TARGET"].strip(),
            progress=progress,
        )

    def close(self) -> None:
        self.session_manager.disconnect()
        self.workspace.close()


def _boolean_option(name: str, value: str) -> bool:
    normalized = value.casefold()
    if normalized not in {"true", "false"}:
        raise ConfigurationError(f"{name} must be true or false")
    return normalized == "true"
