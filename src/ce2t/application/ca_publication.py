from __future__ import annotations

from ldap3.utils.conv import escape_filter_chars

from ce2t.analysis.ca_policy_access import ca_service_access
from ce2t.application.ca_change import apply_ca_change
from ce2t.application.ca_target import authority_address, workspace_authority
from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.application.operation_actor import resolve_operation_actor
from ce2t.application.options import boolean_option
from ce2t.codecs.ca_templates import encode_templates, parse_templates, same_templates
from ce2t.enumeration.normalization import string_value
from ce2t.exceptions import ConfigurationError
from ce2t.models.constants import CA_ACCESS_ADMIN
from ce2t.transport.ca_security import CASecurityTarget, CASecurityTransport


class CAPublicationService:
    def __init__(self, transport: CASecurityTransport | None = None) -> None:
        self._transport = transport or CASecurityTransport()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        credentials = context.credentials
        if credentials is None:
            raise ConfigurationError("Publishing a template needs the connected session")
        dry_run = boolean_option(context.values, "DRY_RUN", default=True)
        name = context.values.get("TEMPLATE", "").strip()
        if not name or any(ord(c) < 32 for c in name):
            raise ConfigurationError("TEMPLATE must be an existing template common name")
        snapshot = context.workspace.latest_snapshot()
        if snapshot is None:
            raise ConfigurationError("No assessment in this workspace; run scan/all first")
        if context.domain.casefold() != snapshot.domain.dns_name.casefold():
            raise ConfigurationError("Connected domain differs from the assessment domain")
        authority = workspace_authority(context, context.values["CA"].strip())
        target = CASecurityTarget(
            context.domain, authority.name, authority.dns_host_name,
            authority_address(context, authority),
        )
        for record in context.workspace.open_ca_modifications():
            if (
                record.operation == "PUBLISH_TEMPLATE"
                and record.domain.casefold() == target.domain.casefold()
                and record.ca_host.casefold() == target.ca_host.casefold()
                and record.ca_name.casefold() == target.ca_name.casefold()
            ):
                raise ConfigurationError(
                    f"CA#{record.id} holds an unrestored publication on {authority.name}; "
                    "restore it with exploit/rollback before publishing again"
                )

        actor = resolve_operation_actor(context, snapshot.domain)
        context.progress(f"Reading the live template publication list of {authority.name}")
        original = self._transport.read_templates(target, credentials)
        entries = parse_templates(original)
        if name.casefold() in {item.casefold() for item, _ in entries}:
            return ModuleResult(status="ok", messages=(
                f"{authority.name} already publishes {name}; nothing to write.",
            ))
        security = self._transport.read(target, credentials)
        if ca_service_access(security, actor.token_sids, CA_ACCESS_ADMIN) is not True:
            raise ConfigurationError(
                f"Publishing needs confirmed ManageCA for {actor.name} on {authority.name}"
            )

        # Read the actual object, including templates created after the last scan.
        base = (
            "CN=Certificate Templates,CN=Public Key Services,CN=Services,"
            + snapshot.domain.configuration_naming_context
        )
        templates = context.require_directory().search(
            base, f"(&(objectClass=pKICertificateTemplate)(cn={escape_filter_chars(name)}))",
            ["cn", "msPKI-Cert-Template-OID"],
        )
        if len(templates) != 1:
            raise ConfigurationError(f"Template {name} does not resolve to one readable object")
        actual = string_value(templates[0].value("cn"))
        oid = string_value(templates[0].value("msPKI-Cert-Template-OID"))
        if actual.casefold() != name.casefold():
            raise ConfigurationError("The returned template name differs from TEMPLATE")
        try:
            applied = encode_templates((*entries, (actual, oid)))
        except ValueError as exc:
            raise ConfigurationError(f"Invalid template publication data: {exc}") from exc
        messages = [
            f"Plan: PUBLISH_TEMPLATE {actual} on {authority.name} ({authority.dns_host_name})",
            f"  Actor: {actor.name} ({actor.sid}) holds ManageCA",
            f"  Publish: add {actual}; preserve {len(entries)} existing template(s)",
            "  Restore: exploit/rollback restores the prior list only if no conflict is found",
            "Publication does not prove enrollment or successful certificate issuance.",
        ]
        if dry_run:
            return ModuleResult(
                status="dry-run", messages=(*messages, "Set DRY_RUN false to execute.")
            )
        record = context.workspace.record_ca_modification(
            module_name="exploit/esc7", operation="PUBLISH_TEMPLATE",
            ca_id=authority.stable_id, domain=target.domain, ca_name=target.ca_name,
            ca_host=target.ca_host, address=target.address, actor_sid=actor.sid,
            original=original, applied=applied,
        )
        record = apply_ca_change(
            context, record,
            read=lambda: self._transport.read_templates(target, credentials),
            write=lambda: self._transport.write_templates(
                target, credentials, expected=original, templates=applied,
            ),
            matches=same_templates,
        )
        messages.append(
            f"{actual} published on {authority.name}; live list verified. "
            f"Record CA#{record.id} remains open until exploit/rollback."
        )
        if record.detail:
            messages.append(record.detail)
        return ModuleResult(status="ok", messages=tuple(messages))
