from __future__ import annotations

import os
import shlex
import tempfile
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import BinaryIO

from ce2t.application.ca_target import published_authorities
from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.application.data_report import collected_data_report
from ce2t.application.dc_resolution import resolve_domain_controller
from ce2t.application.exploit.ca_rollback import describe_ca_record
from ce2t.application.exploit.rollback import describe_record
from ce2t.application.options import boolean_option
from ce2t.application.outputs import create_private, output_pfx_password
from ce2t.exceptions import ConfigurationError
from ce2t.models import CertificateAuthority, CollectionSnapshot
from ce2t.modules.base import BaseModule
from ce2t.output.console import WARNING_PREFIX, ConsoleRenderer
from ce2t.output.sanitization import terminal_safe
from ce2t.shell.command_registry import BaseCommand, CommandRegistry
from ce2t.shell.pager import view
from ce2t.shell.session_context import (
    CONNECTION_OPTION_HELP,
    FINDING_SOURCE,
    RuntimeContext,
)
from ce2t.transport.auth import (
    AuthMethod,
    ConnectionSettings,
    CredentialMaterial,
    normalize_ntlm_hash,
)
from ce2t.transport.ccache import ResolvedCCache, from_base64, from_path

USAGE_SHOW = "Usage: show modules|options|findings|finding <id>|rollbacks|data|loot|workspaces"
USAGE_DATA = "Usage: show data [all|ca|template <name>|export [directory]]"
USAGE_EXPORT = "Usage: export options"
USAGE_SET = "Usage: set KEY VALUE, or set KEY=VALUE [KEY=VALUE ...]"


@contextmanager
def _create_private_atomic(path: Path, label: str = "OUTPUT") -> Generator[BinaryIO, None, None]:
    """Create a private file that reaches path only once it was written whole.

    Content goes to a sibling temporary file and is moved onto path on a clean close; a
    failed write removes both. Existing paths and symlinks are refused by create_private.

    Use label as the option name in errors.
    """
    create_private(path, label).close()
    try:
        descriptor, name = tempfile.mkstemp(
            dir=path.parent, prefix=f".{path.name}.", suffix=".part"
        )
    except (OSError, ValueError) as exc:
        path.unlink(missing_ok=True)
        reason = (exc.strerror if isinstance(exc, OSError) else None) or "invalid path"
        raise ConfigurationError(f"{label} {path} cannot be created ({reason})") from exc

    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        # Also on an interrupt, so a cancelled export does not claim the path either.
        temporary.unlink(missing_ok=True)
        path.unlink(missing_ok=True)
        raise


class Command(BaseCommand):
    def __init__(self, context: RuntimeContext, renderer: ConsoleRenderer) -> None:
        self.context = context
        self.renderer = renderer


class UseCommand(Command):
    name = "use"
    description = "Select a module"

    def execute(self, args: list[str]) -> bool:
        if len(args) != 1:
            raise ConfigurationError("Usage: use <module>")
        module = self.context.select_module(args[0])
        self.renderer.message(f"Module loaded: {module.name}")
        return True


class SetCommand(Command):
    name = "set"
    description = (
        "Set one option, or several as KEY=VALUE. Omit the value of a secret to enter it "
        "at a hidden prompt"
    )

    def __init__(
        self,
        context: RuntimeContext,
        renderer: ConsoleRenderer,
        secret_reader: Callable[[str], str],
    ) -> None:
        super().__init__(context, renderer)
        self._secret_reader = secret_reader

    def execute(self, args: list[str]) -> bool:
        # One KEY=VALUE makes the whole line pairs, so a lone value may still hold '='.
        if args and "=" in args[0]:
            return self._set_pairs(args)
        if args and self.context.current_module is not None:
            option = next(
                (item for item in self.context.current_module.options
                 if item.name == args[0].upper()),
                None,
            )
            if option is not None and option.sensitive:
                if len(args) != 1:
                    raise ConfigurationError(
                        f"Use set {option.name} without a value to enter it at the hidden prompt"
                    )
                value = self._secret_reader(f"{option.name}: ")
                self.context.set_option(option.name, value)
                self.renderer.message(f"{option.name} => <redacted>")
                return True
        if len(args) < 2:
            raise ConfigurationError(USAGE_SET)
        name, value = args[0], " ".join(args[1:])
        self.context.set_option(name, value)
        self.renderer.message(f"{name.upper()} => {value}")
        return True

    def _set_pairs(self, args: list[str]) -> bool:
        """Apply KEY=VALUE pairs together: one refused pair leaves every option untouched."""
        pairs: list[tuple[str, str]] = []
        for argument in args:
            name, separator, value = argument.partition("=")
            if not separator or not name:
                raise ConfigurationError(USAGE_SET)
            pairs.append((name.upper(), value))
        module = self.context.current_module
        secrets = [
            name
            for name, _ in pairs
            if any(
                option.name == name and option.sensitive
                for option in (module.options if module is not None else ())
            )
        ]
        if secrets:
            raise ConfigurationError(
                f"Use set {secrets[0]} without a value to enter it at the hidden prompt"
            )
        # Nothing is echoed before every pair is in, so a refusal never reports a value as set.
        self.context.set_options(pairs)
        for name, value in pairs:
            self.renderer.message(f"{name} => {value}")
        return True


class UnsetCommand(Command):
    name = "unset"
    description = "Clear an option or restore its default"

    def execute(self, args: list[str]) -> bool:
        if len(args) != 1:
            raise ConfigurationError("Usage: unset <option>")
        self.context.unset_option(args[0])
        self.renderer.message(f"{args[0].upper()} reset to default")
        return True


class ConnectCommand(Command):
    name = "connect"
    description = "Connect to the domain controller and choose the CA to assess"

    def __init__(
        self,
        context: RuntimeContext,
        renderer: ConsoleRenderer,
        secret_reader: Callable[[str], str],
        choice_reader: Callable[[str], str] = input,
    ) -> None:
        super().__init__(context, renderer)
        self._secret_reader = secret_reader
        self._choice_reader = choice_reader

    def execute(self, args: list[str]) -> bool:
        if args:
            raise ConfigurationError("Usage: connect")
        username = self.context.connection_values["USERNAME"].strip()
        method_text = self.context.connection_values["AUTH_METHOD"].casefold()
        try:
            method = AuthMethod(method_text)
        except ValueError as exc:
            raise ConfigurationError(
                "AUTH_METHOD must be password, ntlm_hash or kerberos"
            ) from exc
        # Kerberos takes the identity from the ticket, so USERNAME is optional only there.
        if method is not AuthMethod.KERBEROS and not username:
            raise ConfigurationError("Missing connection setting: USERNAME")
        # Settle every setting before asking for the secret.
        settings, notes = resolve_domain_controller(self.context.connection_settings())
        settings.validate()
        for note in notes:
            self.renderer.progress(note)
        if not settings.use_ldaps:
            self.renderer.warning(
                "LDAP is unencrypted; credentials and directory data may be exposed"
            )
        elif not settings.verify_tls:
            self.renderer.warning("TLS certificate verification is explicitly disabled")
        credentials = self._read_credential(settings, username, method)
        self.context.ca_host = ""
        directory = self.context.session_manager.connect(settings, credentials)
        self.renderer.success(f"Connected using {directory.security_summary}")
        if not self.context.connection_values["CA_HOST_NAME"].strip():
            self.context.ca_host = self._choose_authority(
                published_authorities(directory, settings.domain)
            )
        return True

    def _read_credential(
        self, settings: ConnectionSettings, username: str, method: AuthMethod
    ) -> CredentialMaterial:
        """Prompt for the secret and build the session credential."""
        if method is AuthMethod.KERBEROS:
            if not settings.dc_host_name.strip():
                raise ConfigurationError(
                    "Kerberos authentication needs DC_HOST_NAME for the ldap service principal"
                )
            raw = self._secret_reader("ccache path, loot #, or base64: ").strip()
            if not raw:
                raise ConfigurationError("A credential cache is required")
            ccache = self._resolve_ccache(raw)
            principal = f"{ccache.username}@{ccache.domain}"
            if ccache.domain.casefold() != settings.domain.casefold() or (
                username and username.casefold() not in {
                    ccache.username.casefold(), principal.casefold()
                }
            ):
                raise ConfigurationError("USERNAME and DOMAIN must match the ccache principal")
            return CredentialMaterial(
                username=ccache.username,
                secret=ccache.secret,
                method=method,
                kdc_host=settings.dc_ip or settings.dc_host_name,
            )
        prompt = "Password: " if method is AuthMethod.PASSWORD else "NT or LM:NT hash: "
        secret = self._secret_reader(prompt)
        if not secret:
            raise ConfigurationError("A credential secret is required")
        if method is AuthMethod.NTLM_HASH:
            secret = normalize_ntlm_hash(secret)
        return CredentialMaterial(username=username, secret=secret, method=method)

    def _resolve_ccache(self, raw: str) -> ResolvedCCache:
        """Resolve ccache input: a loot number, a file path, or a pasted base64 cache."""
        if raw.isdecimal():
            record = self.context.workspace.artifact(int(raw))
            if record is None:
                raise ConfigurationError(f"There is no loot #{raw}. See show loot")
            if record.kind.casefold() != "ccache":
                raise ConfigurationError(f"Loot #{raw} is a {record.kind}, not a ccache")
            return from_path(Path(record.path))
        try:
            if Path(raw).expanduser().is_file():
                return from_path(Path(raw))
        except OSError:
            pass  # A base64 cache can exceed the filesystem's maximum filename length.
        return from_base64(raw)

    def _choose_authority(self, authorities: tuple[CertificateAuthority, ...]) -> str:
        """One CA is assessed per connection: the only one published, or the operator's pick."""
        if not authorities:
            return ""
        chosen = authorities[0]
        if len(authorities) > 1:
            for number, authority in enumerate(authorities, 1):
                self.renderer.message(f"[{number}] {authority.name} ({authority.dns_host_name})")
            answer = self._choice_reader(
                f"CA to assess on this connection [1-{len(authorities)}]: "
            ).strip()
            # isdecimal, not isdigit: superscripts pass isdigit but int() rejects them.
            if not answer.isdecimal() or not 1 <= int(answer) <= len(authorities):
                raise ConfigurationError(
                    "No CA chosen; set CA_HOST_NAME or connect again to choose one"
                )
            chosen = authorities[int(answer) - 1]
        self.renderer.progress(f"Assessing CA {chosen.name} ({chosen.dns_host_name})")
        return chosen.dns_host_name


class RunCommand(Command):
    name = "run"
    description = "Run the selected module"

    def __init__(
        self,
        context: RuntimeContext,
        renderer: ConsoleRenderer,
        confirm_reader: Callable[[str], str],
        secret_reader: Callable[[str], str],
    ) -> None:
        super().__init__(context, renderer)
        self._confirm_reader = confirm_reader
        self._secret_reader = secret_reader

    def execute(self, args: list[str]) -> bool:
        if args:
            raise ConfigurationError("Usage: run")
        module = self.context.current_module
        if module is None:
            raise ConfigurationError("No module selected")
        if module.requires_session and not self.context.session_manager.connected:
            raise ConfigurationError("Not connected; run connect first")
        # Recheck the bound finding: a rescan since binding may have superseded it.
        self.context.bind_finding_options()
        missing = module.validate(self.context.module_values)
        if missing:
            raise ConfigurationError(f"Missing required options: {', '.join(missing)}")
        if module.requires_session:
            domain = self.context.validate_session_identity()
            if not self._confirm_workspace_domain(domain):
                self.renderer.warning(
                    "Run cancelled. Use another workspace: workspace new|load <name>"
                )
                return True
            credentials = self.context.session_manager.credentials_copy()
            try:
                result = self._run_module(
                    module, self.context.module_run_context(credentials, self.renderer.progress)
                )
            finally:
                credentials.clear()
        else:
            result = self._run_module(
                module, self.context.independent_run_context(self.renderer.progress)
            )
        # Only an assessment replaces the active finding list; other modules leave it alone.
        if result.snapshot is not None:
            self.context.latest_findings = list(result.findings)
            self._render_collection(result.snapshot, len(result.findings))
        for message in result.messages:
            if result.status == "dry-run":
                self.renderer.message(message, "yellow")
            elif message.startswith(WARNING_PREFIX):
                self.renderer.warning(message.removeprefix(WARNING_PREFIX))
            elif result.status == "ok":
                self.renderer.success(message)
            elif result.status == "error":
                self.renderer.error(message)
            else:
                self.renderer.warning(message)
        for artifact in result.artifacts:
            detail = f" ({artifact.detail})" if artifact.detail else ""
            # Absolute, so the entry still points at the file from another directory.
            number = self.context.workspace.add_artifact(
                artifact.kind,
                str(Path(artifact.path).expanduser().absolute()),
                artifact.principal,
                module.name,
                artifact.detail,
            )
            self.renderer.success(
                f"{artifact.kind} written to {artifact.path}{detail}. Registered as loot "
                f"#{number}"
            )
        # An assessment always shows its table, even an empty one, as it did before.
        if result.snapshot is not None or result.findings:
            self.renderer.print_findings(result.findings)
        return True

    def _run_module(self, module: BaseModule, context: ModuleRunContext) -> ModuleResult:
        if any(option.name == "ENCRYPT_PFX" for option in module.options) and boolean_option(
            context.values, "ENCRYPT_PFX", default=False
        ):
            context = replace(context, pfx_password=self._secret_reader("Output PFX password: "))
            output_pfx_password(context)
        context = replace(
            context,
            values={**context.values, **self._loot_paths(module, context)},
            write=self.renderer.message,
        )
        return module.run(context)

    def _loot_paths(self, module: BaseModule, context: ModuleRunContext) -> dict[str, str]:
        """Turn loot IDs into file paths, and stop on a registered file that is gone."""
        paths: dict[str, str] = {}
        workspace = self.context.workspace
        for option in module.options:
            value = context.values.get(option.name, "").strip()
            if not option.artifact or not value:
                continue
            if value.isdecimal():
                record = workspace.artifact(int(value))
                if record is None:
                    raise ConfigurationError(
                        f"{option.name}: there is no loot #{value}. See show loot, or set a path"
                    )
                if record.kind.casefold() != option.artifact.casefold():
                    raise ConfigurationError(
                        f"{option.name} needs a {option.artifact}, but loot #{value} is a "
                        f"{record.kind}"
                    )
                paths[option.name] = record.path
            else:
                record = workspace.artifact_at(str(Path(value).expanduser().absolute()))
            if record is not None and not Path(record.path).exists():
                answer = self._confirm_reader(
                    f"Loot #{record.id} ({record.path}) no longer exists on disk. "
                    "Remove it from the registry? [y/N] "
                )
                if answer.strip().casefold() in {"y", "yes"}:
                    workspace.remove_artifact(record.id)
                raise ConfigurationError(
                    f"{option.name}: the file of loot #{record.id} is gone. Choose another "
                    "entry from show loot, or set a path"
                )
        return paths

    def _render_collection(self, snapshot: CollectionSnapshot, finding_count: int) -> None:
        self.renderer.message(
            f"Collected {len(snapshot.certificate_authorities)} CA(s), "
            f"{len(snapshot.certificate_templates)} template(s), "
            f"{finding_count} finding(s)."
        )
        for error in snapshot.collection_errors:
            self.renderer.warning(f"An issue with data collection has occured : {error}")
        for ca in snapshot.certificate_authorities:
            if ca.service_policy is not None:
                for error in ca.service_policy.errors:
                    indent = " " * len("[W] ")
                    self.renderer.warning(
                        "An issue with reading CA policy settings has occurred.\n"
                        f"{indent}Check the transport, service, and access details below.\n"
                        f"{indent}Details: ({ca.name}): {error}"
                    )

    def _confirm_workspace_domain(self, domain: str) -> bool:
        """Ask before mixing domains: a complete scan supersedes the other domain's findings."""
        previous = self.context.workspace.last_scan_domain()
        if previous is None or previous.casefold().rstrip(".") == domain.casefold().rstrip("."):
            return True
        self.renderer.warning(
            f"Workspace '{self.context.workspace_name}' holds scans of {previous}, "
            f"but this session is connected to {domain}. Continuing replaces the active "
            f"findings of {previous}."
        )
        answer = self._confirm_reader("Continue in this workspace? [y/N] ")
        return answer.strip().casefold() in {"y", "yes"}


class FindingsCommand(Command):
    name = "findings"
    description = "List active findings"

    def execute(self, args: list[str]) -> bool:
        if args:
            raise ConfigurationError("Usage: findings")
        self.context.latest_findings = self.context.workspace.active_findings()
        self.renderer.print_findings(self.context.latest_findings)
        return True


class ShowCommand(Command):
    name = "show"
    description = (
        "Show modules, options, findings, collected data, loot, workspaces or unrestored "
        "changes"
    )

    def execute(self, args: list[str]) -> bool:
        if not args:
            raise ConfigurationError(USAGE_SHOW)
        subject = args[0].casefold()
        if subject == "modules" and len(args) == 1:
            self.renderer.print_modules(self.context.module_registry.all())
        elif subject == "options" and len(args) == 1:
            self._show_options()
        elif subject == "findings" and len(args) == 1:
            self.context.latest_findings = self.context.workspace.active_findings()
            self.renderer.print_findings(self.context.latest_findings)
        elif subject == "finding" and len(args) == 2:
            self._show_finding(args[1])
        elif subject == "rollbacks" and len(args) == 1:
            self._show_rollbacks()
        elif subject == "data":
            self._show_data(args[1:])
        elif subject == "loot" and len(args) == 1:
            self._show_loot()
        elif subject == "workspaces" and len(args) == 1:
            self._show_workspaces()
        else:
            raise ConfigurationError(USAGE_SHOW)
        return True

    def _show_workspaces(self) -> None:
        store = self.context.workspace_store
        # Compared as directories: on a case-insensitive filesystem `workspace load LAB`
        # opens the directory listed as "lab".
        current = self.context.workspace.directory
        self.renderer.message(
            "\n".join(
                f"{name} (current)" if (store.root / name).samefile(current) else name
                for name in store.list_workspaces()
            )
        )

    def _show_loot(self) -> None:
        """Credential files this workspace registered; the secrets stay in those files."""
        records = self.context.workspace.artifacts()
        if not records:
            self.renderer.message("No loot is registered in this workspace.")
            return
        self.renderer.print_loot(
            [
                (
                    str(record.id),
                    record.kind,
                    record.principal or "-",
                    record.module_name,
                    record.created_at,
                    record.path + ("" if Path(record.path).exists() else " (missing)"),
                )
                for record in records
            ]
        )

    def _show_data(self, args: list[str]) -> None:
        """Browse or export what the latest scan collected; findings play no part."""
        snapshot = self.context.workspace.latest_snapshot()
        if snapshot is None:
            raise ConfigurationError("This workspace holds no collected data. Run scan/all first")
        scope = args[0].casefold() if args else "all"
        title = f"CE2T collected data | workspace {self.context.workspace_name} | "
        if scope in {"all", "ca"} and len(args) <= 1:
            view(terminal_safe(collected_data_report(snapshot, scope)), title + scope)
        elif scope == "template" and len(args) >= 2:
            name = " ".join(args[1:])
            report = collected_data_report(snapshot, scope, name)
            view(terminal_safe(report), f"{title}template {name}")
        elif scope == "export" and len(args) <= 2:
            directory = Path(args[1]) if len(args) == 2 else self.context.workspace.directory
            if not directory.is_dir():
                raise ConfigurationError(f"{directory} is not an existing directory")
            path = directory / f"{datetime.now():%Y%m%d%H%M%S}_ce2t_data.txt"
            with _create_private_atomic(path, "Export file") as handle:
                handle.write(terminal_safe(collected_data_report(snapshot)).encode())
            self.renderer.success(f"Collected data written to {path}")
        else:
            raise ConfigurationError(USAGE_DATA)

    def _show_options(self) -> None:
        self.renderer.message("Connection options", "bold")
        independent = (
            self.context.current_module is not None
            and not self.context.current_module.requires_session
        )
        self.renderer.print_options(
            [
                (key, value or "-", "no", "Not used by this module.")
                if independent and key in {"USERNAME", "AUTH_METHOD"}
                else (key, value or "-", *CONNECTION_OPTION_HELP[key])
                for key, value in self.context.connection_values.items()
            ]
        )
        # self.renderer.message("One of DC_IP or DC_HOST_NAME is required.")
        if independent:
            self.renderer.message("This module runs without connect and without USERNAME.")
        if self.context.current_module is not None:
            self.renderer.message(f"Module options: {self.context.current_module.name}", "bold")
            rows = []
            for option in self.context.current_module.options:
                value = self.context.module_values.get(option.name, option.default or "-")
                if option.sensitive and value != "-":
                    value = "<redacted>"
                if self.context.module_value_sources.get(option.name) == FINDING_SOURCE:
                    value += " (from finding)"
                rows.append(
                    (option.name, value, "yes" if option.required else "no", option.description)
                )
            self.renderer.print_options(rows)

    def _show_rollbacks(self) -> None:
        """Directory and CA changes this workspace recorded and has not restored."""
        records = self.context.workspace.open_modifications()
        ca_records = self.context.workspace.open_ca_modifications()
        if not records and not ca_records:
            self.renderer.message("No unrestored modifications are recorded.")
            return
        self.renderer.warning(
            f"{len(records) + len(ca_records)} unrestored modification(s) recorded "
            f"in workspace '{self.context.workspace_name}'"
        )
        for record in records:
            self.renderer.message(
                f"#{record.id} {record.state} {record.created_at} {record.module_name} "
                f"{record.object_name}\n    {record.distinguished_name}\n"
                f"    undo: {describe_record(record)}"
                + (f"\n    detail: {record.detail}" if record.detail else "")
            )
        for ca_record in ca_records:
            self.renderer.message(
                f"#{ca_record.id} {ca_record.state} {ca_record.created_at} "
                f"{ca_record.module_name} {ca_record.ca_name} on {ca_record.ca_host}\n"
                f"    undo: {describe_ca_record(ca_record)}"
                + (f"\n    detail: {ca_record.detail}" if ca_record.detail else "")
            )

    def _show_finding(self, finding_id: str) -> None:
        findings = self.context.workspace.active_findings()
        exact = [finding for finding in findings if finding.id == finding_id]
        if len(exact) != 1:
            raise ConfigurationError(f"Active finding not found: {finding_id}")
        self.renderer.print_finding(exact[0])


class WorkspaceCommand(Command):
    name = "workspace"
    description = "Create, load or list workspaces"

    def execute(self, args: list[str]) -> bool:
        if args == ["list"]:
            names = self.context.workspace_store.list_workspaces()
            self.renderer.message(", ".join(names) if names else "No workspaces")
            return True
        if len(args) == 2 and args[0] in {"new", "load"}:
            dropped = self.context.switch_workspace(args[1])
            self.renderer.message(f"Workspace loaded: {args[1]}")
            if dropped:
                self.renderer.warning(
                    "FINDING_ID and the values bound from it were cleared: "
                    "findings belong to the workspace they came from."
                )
            return True
        raise ConfigurationError("Usage: workspace new|load <name> | workspace list")


class ExportCommand(Command):
    name = "export"
    description = "Print the options of the current context as a set command to paste back"

    def execute(self, args: list[str]) -> bool:
        if [arg.casefold() for arg in args] != ["options"]:
            raise ConfigurationError(USAGE_EXPORT)
        module = self.context.current_module
        # A selected module exports its own options; the connection options are the bare shell's.
        pairs, secrets = (
            self._module_pairs(module) if module is not None else (self._connection_pairs(), [])
        )
        if pairs:
            self.renderer.copyable(
                "set " + " ".join(f"{name}={shlex.quote(value)}" for name, value in pairs)
            )
        else:
            self.renderer.message("No option of this context holds a value.")
        if secrets:
            self.renderer.message(
                f"Entered at a hidden prompt, so not exported: {', '.join(secrets)}"
            )
        return True

    def _connection_pairs(self) -> list[tuple[str, str]]:
        """Include empty values so replay also clears later connection overrides."""
        return list(self.context.connection_values.items())

    def _module_pairs(self, module: BaseModule) -> tuple[list[tuple[str, str]], list[str]]:
        """Effective module options, less the secrets and the values a finding derived."""
        pairs: list[tuple[str, str]] = []
        secrets: list[str] = []
        for option in module.options:
            # FINDING_ID is exported, so its derived values are re-derived on the way back.
            if self.context.module_value_sources.get(option.name) == FINDING_SOURCE:
                continue
            value = self.context.module_values.get(option.name, option.default or "")
            if option.sensitive:
                if value:
                    secrets.append(option.name)
            elif value.strip() or option.name in self.context.module_values:
                # An explicit empty value can override a finding's preset.
                pairs.append((option.name, value))
        return pairs, secrets


class BackCommand(Command):
    name = "back"
    description = "Leave the selected module"

    def execute(self, args: list[str]) -> bool:
        if args:
            raise ConfigurationError("Usage: back")
        self.context.current_module = None
        self.context.module_values = {}
        return True


class HelpCommand(Command):
    name = "help"
    description = "List commands"

    def __init__(
        self,
        context: RuntimeContext,
        renderer: ConsoleRenderer,
        registry_provider: Callable[[], CommandRegistry],
    ) -> None:
        super().__init__(context, renderer)
        self._registry_provider = registry_provider

    def execute(self, args: list[str]) -> bool:
        if args:
            raise ConfigurationError("Usage: help")
        self.renderer.print_commands(
            [(command.name, command.description) for command in self._registry_provider().all()]
        )
        return True


class ExitCommand(Command):
    name = "exit"
    description = "Exit CE2T"

    def execute(self, args: list[str]) -> bool:
        if args:
            raise ConfigurationError("Usage: exit")
        return False


def build_command_registry(
    context: RuntimeContext,
    renderer: ConsoleRenderer,
    secret_reader: Callable[[str], str],
    confirm_reader: Callable[[str], str] = input,
) -> CommandRegistry:
    registry = CommandRegistry()
    registry.register(UseCommand(context, renderer))
    registry.register(SetCommand(context, renderer, secret_reader))
    registry.register(UnsetCommand(context, renderer))
    registry.register(ConnectCommand(context, renderer, secret_reader, confirm_reader))
    registry.register(RunCommand(context, renderer, confirm_reader, secret_reader))
    registry.register(FindingsCommand(context, renderer))
    registry.register(ShowCommand(context, renderer))
    registry.register(WorkspaceCommand(context, renderer))
    registry.register(ExportCommand(context, renderer))
    registry.register(BackCommand(context, renderer))
    registry.register(ExitCommand(context, renderer))
    registry.register(HelpCommand(context, renderer, lambda: registry))
    return registry
