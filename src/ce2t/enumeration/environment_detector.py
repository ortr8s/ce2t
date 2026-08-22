from __future__ import annotations

from ce2t.enumeration.normalization import dns_name_from_dn, sid_value, string_value
from ce2t.exceptions import CollectionError
from ce2t.models import DomainInfo
from ce2t.transport.interfaces import DirectoryTransport, RawDirectoryEntry


class EnvironmentDetector:
    """Collects domain/forest context before AD CS object enumeration."""

    def __init__(self, directory: DirectoryTransport, configured_domain: str) -> None:
        self._directory = directory
        self._configured_domain = configured_domain

    def detect(self) -> DomainInfo:
        root = self._single(
            self._directory.search(
                "",
                "(objectClass=*)",
                [
                    "defaultNamingContext",
                    "configurationNamingContext",
                    "rootDomainNamingContext",
                    "dnsHostName",
                ],
                scope="BASE",
            ),
            "RootDSE",
        )
        default_nc = string_value(root.value("defaultNamingContext"))
        config_nc = string_value(root.value("configurationNamingContext"))
        root_nc = string_value(root.value("rootDomainNamingContext")) or default_nc
        if not default_nc or not config_nc:
            raise CollectionError("RootDSE did not expose required naming contexts")

        domain_entry = self._single(
            self._directory.search(
                default_nc, "(objectClass=domainDNS)", ["objectSid"], scope="BASE"
            ),
            "domain object",
        )
        domain_sid = sid_value(domain_entry)
        if not domain_sid:
            raise CollectionError("Domain SID could not be normalized")

        return DomainInfo(
            dns_name=self._configured_domain,
            default_naming_context=default_nc,
            configuration_naming_context=config_nc,
            domain_sid=domain_sid,
            source_dc=string_value(root.value("dnsHostName")) or "unknown",
            forest_name=dns_name_from_dn(root_nc),
            root_domain_naming_context=root_nc,
        )

    @staticmethod
    def _single(entries: list[RawDirectoryEntry], label: str) -> RawDirectoryEntry:
        if len(entries) != 1:
            raise CollectionError(f"Expected one {label} entry, received {len(entries)}")
        return entries[0]
