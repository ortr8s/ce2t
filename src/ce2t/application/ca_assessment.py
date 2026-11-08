from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import replace
from urllib.parse import urlsplit

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.enumeration.normalization import string_value
from ce2t.enumeration.principal_resolver import PrincipalResolver
from ce2t.exceptions import ConfigurationError
from ce2t.models import CollectionSnapshot, EndpointProtocol, EnrollmentEndpoint
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.ca_policy import CAPolicyReader
from ce2t.transport.http_endpoint import HTTPEndpointProber
from ce2t.transport.interfaces import DirectoryTransport

WEB_ENROLLMENT_SOURCE = "web-enrollment-probe"


class CAAssessmentCollector:
    def __init__(
        self, reader: CAPolicyReader | None = None, prober: HTTPEndpointProber | None = None
    ) -> None:
        self.reader = reader or CAPolicyReader()
        self.prober = prober or HTTPEndpointProber()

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
        ca_file: str = "",
        progress: Callable[[str], None] = lambda _: None,
    ) -> CollectionSnapshot:
        addresses = _ca_addresses(snapshot, ca_server, ca_address)
        if target_user:
            snapshot = self._resolve_target(snapshot, directory, target_user)
        authorities = []
        for ca in snapshot.certificate_authorities:
            progress(f"Reading CA policy: {ca.name} ({ca.dns_host_name}); RPC with RRP recovery")
            address = addresses.get(ca.dns_host_name.casefold(), "")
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
        snapshot = self._probe_endpoints(
            snapshot, domain, credentials, addresses, progress, ca_file
        )
        return self._resolve_ca_trustees(snapshot, directory)

    def _probe_endpoints(
        self,
        snapshot: CollectionSnapshot,
        domain: str,
        credentials: CredentialMaterial,
        addresses: dict[str, str],
        progress: Callable[[str], None],
        ca_file: str = "",
    ) -> CollectionSnapshot:
        """Observe NTLM relay conditions on published CES URLs and each CA's /certsrv."""
        endpoints = list(snapshot.enrollment_endpoints)
        known = {endpoint.url.casefold() for endpoint in endpoints}
        for ca in snapshot.certificate_authorities:
            if not ca.dns_host_name:
                continue
            for protocol in (EndpointProtocol.HTTP, EndpointProtocol.HTTPS):
                url = f"{protocol.value}://{ca.dns_host_name}/certsrv/"
                if url.casefold() not in known:
                    endpoints.append(
                        EnrollmentEndpoint(
                            stable_id=hashlib.sha256(f"{ca.stable_id}|{url}".encode()).hexdigest(),
                            ca_id=ca.stable_id,
                            protocol=protocol,
                            url=url,
                            source=WEB_ENROLLMENT_SOURCE,
                        )
                    )
        observed = []
        errors = list(snapshot.collection_errors)
        for endpoint in endpoints:
            if endpoint.protocol not in (EndpointProtocol.HTTP, EndpointProtocol.HTTPS):
                observed.append(endpoint)
                continue
            host = urlsplit(endpoint.url).hostname or ""
            address = addresses.get(host.casefold(), "")
            progress(f"Probing enrollment endpoint: {endpoint.url}")
            observation = self.prober.observe(
                endpoint.url, domain, credentials, address=address, ca_file=ca_file
            )
            for error in observation.errors:
                progress(f"Enrollment endpoint {endpoint.url}: {error}")
                errors.append(f"Enrollment endpoint {endpoint.url}: {error}")
            if endpoint.source == WEB_ENROLLMENT_SOURCE and (
                observation.present is False or observation.reachable is False
            ):
                continue  # Web enrollment is not installed, or nothing listens on the port.
            observed.append(
                replace(
                    endpoint,
                    reachable=observation.reachable,
                    ntlm_enabled=observation.ntlm_enabled,
                    extended_protection=observation.extended_protection,
                )
            )
        return replace(
            snapshot,
            collection_errors=tuple(errors),
            enrollment_endpoints=tuple(
                sorted(observed, key=lambda item: (item.url.casefold(), item.stable_id))
            ),
        )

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


def _ca_addresses(
    snapshot: CollectionSnapshot, ca_server: str, ca_address: str
) -> dict[str, str]:
    """Pair comma-separated CA_HOST_NAME and CA_IP entries by position."""
    hosts = [item.strip() for item in ca_server.split(",") if item.strip()]
    addresses = [item.strip() for item in ca_address.split(",") if item.strip()]
    if len(hosts) != len(addresses):
        raise ConfigurationError("CA_HOST_NAME and CA_IP need the same number of entries")
    collected = {ca.dns_host_name.casefold() for ca in snapshot.certificate_authorities}
    unknown = [host for host in hosts if host.casefold() not in collected]
    if unknown:
        raise ConfigurationError(
            f"CA_HOST_NAME does not match a collected CA: {', '.join(unknown)}"
        )
    return {host.casefold(): address for host, address in zip(hosts, addresses, strict=True)}
