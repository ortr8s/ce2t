from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.enumeration.normalization import string_value
from ce2t.enumeration.principal_resolver import PrincipalResolver
from ce2t.exceptions import ConfigurationError
from ce2t.models import CollectionSnapshot
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.ca_policy import CAPolicyReader
from ce2t.transport.interfaces import DirectoryTransport


class CAAssessmentCollector:
    def __init__(self, reader: CAPolicyReader | None = None) -> None:
        self.reader = reader or CAPolicyReader()

    def enrich(
        self,
        snapshot: CollectionSnapshot,
        directory: DirectoryTransport,
        domain: str,
        credentials: CredentialMaterial,
        *,
        target_user: str = "",
        ca_server: str = "",
        ca_address: str = "",
        progress: Callable[[str], None] = lambda _: None,
    ) -> CollectionSnapshot:
        if bool(ca_server) != bool(ca_address):
            raise ConfigurationError("Set both CA_SERVER_NAME and CA_TARGET, or neither")
        if ca_server and not any(
            ca.dns_host_name.casefold() == ca_server.casefold()
            for ca in snapshot.certificate_authorities
        ):
            raise ConfigurationError("CA_SERVER_NAME does not match a collected CA")
        if target_user:
            snapshot = self._resolve_target(snapshot, directory, target_user)
        authorities = []
        for ca in snapshot.certificate_authorities:
            progress(f"Reading CA policy: {ca.name} ({ca.dns_host_name}); RPC with RRP recovery")
            address = ca_address if ca.dns_host_name.casefold() == ca_server.casefold() else ""
            policy = self.reader.collect(
                ca, domain, credentials, address=address, progress=progress
            )
            recovered = [name for name, source in policy.field_sources if source == "RRP"]
            if recovered:
                progress(f"CA policy: {ca.name}; RRP fallback supplied {', '.join(recovered)}")
            authorities.append(
                replace(
                    ca,
                    service_policy=policy,
                )
            )
        snapshot = replace(snapshot, certificate_authorities=tuple(authorities))
        return self._resolve_ca_trustees(snapshot, directory)

    @staticmethod
    def _resolve_ca_trustees(
        snapshot: CollectionSnapshot, directory: DirectoryTransport
    ) -> CollectionSnapshot:
        known = {principal.sid.upper() for principal in snapshot.principals}
        sids: set[str] = set()
        for ca in snapshot.certificate_authorities:
            security = ca.service_policy.security if ca.service_policy else None
            try:
                entries = parse_policy_acl(security) if security is not None else None
            except (ValueError, UnicodeError):
                continue
            sids.update(ace.sid.upper() for ace in entries or ())
        sids -= known
        if not sids:
            return snapshot
        resolver = PrincipalResolver(directory, snapshot.domain)
        resolved, errors = resolver.resolve_many(sids)
        errors += tuple(resolver.collection_errors)
        principals = {principal.sid.upper(): principal for principal in snapshot.principals}
        principals.update((principal.sid.upper(), principal) for principal in resolved)
        return replace(
            snapshot,
            principals=tuple(principals[sid] for sid in sorted(principals)),
            collection_errors=snapshot.collection_errors + errors,
            complete=snapshot.complete and not errors,
        )

    @staticmethod
    def _resolve_target(
        snapshot: CollectionSnapshot,
        directory: DirectoryTransport,
        username: str,
    ) -> CollectionSnapshot:
        resolver = PrincipalResolver(directory, snapshot.domain)
        target, target_errors = resolver.resolve_current(username)
        errors = list(target_errors)
        attributes = ("mail", "dNSHostName", "userPrincipalName", "cn")
        entries = directory.search(
            target.distinguished_name, "(objectClass=*)", attributes, scope="BASE"
        )
        if len(entries) != 1:
            raise ConfigurationError("Target account attributes could not be read")
        # Empty tokenGroups can mean access denied/omitted, not an empty group token.
        for principal in (snapshot.current_principal, target):
            token = directory.search(
                principal.distinguished_name, "(objectClass=*)", ["tokenGroups"], scope="BASE"
            )
            if len(token) != 1 or not token[0].raw_values("tokenGroups"):
                errors.append(f"Complete tokenGroups unavailable for {principal.name}")
        return replace(
            snapshot,
            esc3_target=target,
            esc3_target_attributes=tuple(
                (name, string_value(entries[0].value(name))) for name in attributes
            ),
            esc3_verification_errors=tuple(errors),
        )
