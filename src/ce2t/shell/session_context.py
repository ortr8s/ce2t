from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path

from ce2t.application.contract import ModuleRunContext
from ce2t.application.session_manager import SessionManager
from ce2t.config.settings import Settings
from ce2t.exceptions import ConfigurationError
from ce2t.models import Finding
from ce2t.modules.base import BaseModule
from ce2t.modules.registry import ModuleRegistry
from ce2t.transport.auth import ConnectionSettings, CredentialMaterial
from ce2t.workspace.store import WorkspaceStore

SENSITIVE_OPTION_NAMES = frozenset({"PASSWORD", "HASHES", "NT_HASH", "AES_KEY", "CCACHE"})
# Options that select which finding a preset binds; setting them re-derives the rest.
PRESET_OPTIONS = frozenset({"FINDING_ID", "FINDING_PATH"})
OPERATOR_SOURCE = "operator"
FINDING_SOURCE = "finding"


DEFAULT_CONNECTION_VALUES: dict[str, str] = {
    "DC_IP": "",
    "DC_HOST_NAME": "",
    "DOMAIN": "",
    "USERNAME": "",
    "AUTH_METHOD": "password",
    "USE_LDAPS": "true",
    "TLS_VERIFY": "true",
    "CA_TLS_CERT": "",
    "CA_HOST_NAME": "",
    "CA_IP": "",
    "ESC3_TARGET": "",
}

# Option name -> (required, description) for `show options`.
CONNECTION_OPTION_HELP: dict[str, tuple[str, str]] = {
    "DC_IP": (
        "one of",
        "Domain controller IP for LDAP(S). Resolved from DC_HOST_NAME when unset.",
    ),
    "DC_HOST_NAME": (
        "one of",
        "Domain controller FQDN, validated against its LDAPS certificate. Required for "
        "LDAPS while TLS_VERIFY is true; otherwise read from the DC's RootDSE when unset.",
    ),
    "DOMAIN": ("no", "AD DNS domain. Read from the DC's RootDSE when unset."),
    "USERNAME": ("yes", "Account to authenticate as (sAMAccountName or UPN)."),
    "AUTH_METHOD": (
        "no",
        "password or ntlm_hash; the secret is prompted for at connect.",
    ),
    "USE_LDAPS": ("no", "true: LDAPS on 636; false: unencrypted LDAP on 389."),
    "TLS_VERIFY": ("no", "Validate the DC's LDAPS certificate and host name."),
    "CA_TLS_CERT": (
        "no",
        "PEM file of CA certificates trusted for LDAPS validation, instead of the "
        "system store.",
    ),
    "CA_HOST_NAME": (
        "no",
        "CA dNSHostName(s) whose address CA_IP overrides; comma-separate several CAs. "
        "Set with CA_IP.",
    ),
    "CA_IP": (
        "no",
        "Address(es) used to reach CA_HOST_NAME for CA policy and enrollment endpoint "
        "checks, paired with CA_HOST_NAME entries by position.",
    ),
    "ESC3_TARGET": (
        "no",
        "User (sAMAccountName or UPN) to refine ESC3 on-behalf-of assessment.",
    ),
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
        # Provenance per option: OPERATOR beats FINDING beats the module default.
        self.module_value_sources: dict[str, str] = {}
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
        # Work the binding out first, so a refused value leaves every option untouched.
        derived = (
            self._derive_finding_options({**self.module_values, key: value})
            if key in PRESET_OPTIONS
            else None
        )
        self.module_values[key] = value
        self.module_value_sources[key] = OPERATOR_SOURCE
        if derived is not None:
            self._apply_finding_options(derived)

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
        derived = self._derive_finding_options(
            {name: value for name, value in self.module_values.items() if name != key}
        )
        self.module_values.pop(key, None)
        self.module_value_sources.pop(key, None)
        # Dropping an override falls back to the finding-derived value, not the default.
        self._apply_finding_options(derived)

    def bind_finding_options(self) -> None:
        """Re-derive option values from FINDING_ID, refusing a finding no longer active."""
        self._apply_finding_options(self._derive_finding_options(self.module_values))

    def _derive_finding_options(self, values: Mapping[str, str]) -> dict[str, str]:
        module = self.current_module
        finding_id = values.get("FINDING_ID", "").strip()
        if module is None or not finding_id:
            return {}
        findings = self.workspace.active_findings()
        finding = next((item for item in findings if item.id == finding_id), None)
        if finding is None:
            raise ConfigurationError(self._inactive_finding_message(finding_id, findings))
        if finding.esc_id not in module.preset_esc_ids:
            raise ConfigurationError(f"{module.name} has no preset for {finding.esc_id} findings")
        if not finding.related:
            raise ConfigurationError(
                f"{finding.id} holds no structured references; re-run scan/all to collect them"
            )
        index = _selected_path(finding, values.get("FINDING_PATH", ""))
        return module.bind_finding(finding, finding.related[index])

    def _apply_finding_options(self, derived: Mapping[str, str]) -> None:
        for key, source in list(self.module_value_sources.items()):
            if source == FINDING_SOURCE:
                self.module_values.pop(key, None)
                self.module_value_sources.pop(key, None)
        for key, value in derived.items():
            if self.module_value_sources.get(key) == OPERATOR_SOURCE:
                continue
            self.module_values[key] = value
            self.module_value_sources[key] = FINDING_SOURCE

    def _inactive_finding_message(self, finding_id: str, active: list[Finding]) -> str:
        """Finding IDs are scan-scoped; point at the same finding in the latest scan."""
        fingerprint = self.workspace.finding_fingerprint(finding_id)
        if fingerprint is None:
            return f"Active finding not found: {finding_id}"
        current = next((item for item in active if item.fingerprint == fingerprint), None)
        if current is None:
            return f"{finding_id} is no longer reported by the latest scan of this workspace"
        return (
            f"{finding_id} was superseded by a later scan; the same finding is now "
            f"{current.id}. Set FINDING_ID {current.id}"
        )

    def connection_settings(self) -> ConnectionSettings:
        use_ldaps = _boolean_option("USE_LDAPS", self.connection_values["USE_LDAPS"])
        verify_tls = _boolean_option("TLS_VERIFY", self.connection_values["TLS_VERIFY"])
        ca_value = self.connection_values["CA_TLS_CERT"].strip()
        return ConnectionSettings(
            dc_ip=self.connection_values["DC_IP"].strip(),
            dc_host_name=self.connection_values["DC_HOST_NAME"].strip(),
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
        self.module_value_sources = {}
        return module

    def switch_workspace(self, name: str) -> bool:
        """Open another workspace; True when a finding binding had to be dropped."""
        replacement = self.workspace_store.open(name)
        self.workspace.close()
        self.workspace = replacement
        self.workspace_name = name
        self.latest_findings = replacement.active_findings()
        # A bound finding, and everything derived from it, belongs to the previous workspace.
        bound = bool(self.module_values.get("FINDING_ID", "").strip())
        for key in PRESET_OPTIONS:
            self.module_values.pop(key, None)
            self.module_value_sources.pop(key, None)
        self._apply_finding_options({})
        return bound

    def validate_session_identity(self) -> str:
        """Return the session's domain, which may have been derived at connect."""
        identity = self.session_manager.identity
        domain = self.connection_values["DOMAIN"].casefold().strip()
        if (
            identity is None
            or (domain and domain != identity[0].casefold().strip())
            or identity[1].casefold().strip()
            != self.connection_values["USERNAME"].casefold().strip()
        ):
            raise ConfigurationError("Assessment identity changed; reconnect before assessment")
        return identity[0]

    def module_run_context(
        self,
        credentials: CredentialMaterial,
        progress: Callable[[str], None] = lambda _: None,
    ) -> ModuleRunContext:
        domain = self.validate_session_identity()
        return ModuleRunContext(
            directory=self.session_manager.directory,
            domain=domain,
            username=self.connection_values["USERNAME"],
            workspace=self.workspace,
            values=dict(self.module_values),
            # Resolved at connect: DC_IP, DC_HOST_NAME and DOMAIN may have been derived.
            connection=self.session_manager.settings,
            credentials=credentials,
            target_user=self.connection_values["ESC3_TARGET"].strip(),
            ca_server=self.connection_values["CA_HOST_NAME"].strip(),
            ca_address=self.connection_values["CA_IP"].strip(),
            progress=progress,
        )

    def independent_run_context(
        self, progress: Callable[[str], None] = lambda _: None,
    ) -> ModuleRunContext:
        """Use current connection options without borrowing the assessment identity/session."""
        settings = self.connection_settings()
        return ModuleRunContext(
            directory=None,
            domain=settings.domain,
            username="",
            workspace=self.workspace,
            values=dict(self.module_values),
            connection=settings,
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


def _selected_path(finding: Finding, raw: str) -> int:
    raw = raw.strip()
    if not raw:
        return 0
    # isdecimal, not isdigit: superscripts pass isdigit but int() rejects them.
    if not raw.isdecimal() or not 1 <= int(raw) <= len(finding.related):
        raise ConfigurationError(
            f"FINDING_PATH must be between 1 and {len(finding.related)} for {finding.id}"
        )
    return int(raw) - 1
