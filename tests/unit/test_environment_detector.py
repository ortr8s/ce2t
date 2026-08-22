import pytest

from ce2t.enumeration.environment_detector import EnvironmentDetector
from ce2t.exceptions import CollectionError
from ce2t.transport.interfaces import RawDirectoryEntry


class EnvironmentDirectory:
    connected = True
    security_summary = "fixture"

    def __init__(self, *, include_contexts: bool = True) -> None:
        self.include_contexts = include_contexts

    def connect(self) -> None:
        pass

    def close(self) -> None:
        pass

    def search(
        self,
        base,
        ldap_filter,
        attributes,
        *,
        scope="SUBTREE",
        security_descriptor_flags=None,
    ):
        if base == "":
            attributes = {
                "rootDomainNamingContext": "DC=example,DC=test",
                "dnsHostName": "DC01.example.test",
            }
            if self.include_contexts:
                attributes.update(
                    {
                        "defaultNamingContext": "DC=child,DC=example,DC=test",
                        "configurationNamingContext": ("CN=Configuration,DC=example,DC=test"),
                    }
                )
            return [RawDirectoryEntry("", attributes, {})]
        return [
            RawDirectoryEntry(
                base,
                {"objectSid": "S-1-5-21-111-222-333"},
                {},
            )
        ]


def test_environment_detector_normalizes_domain_and_forest_context() -> None:
    domain = EnvironmentDetector(EnvironmentDirectory(), "child.example.test").detect()

    assert domain.dns_name == "child.example.test"
    assert domain.forest_name == "example.test"
    assert domain.root_domain_naming_context == "DC=example,DC=test"
    assert domain.domain_sid == "S-1-5-21-111-222-333"
    assert domain.source_dc == "DC01.example.test"


def test_environment_detector_rejects_incomplete_rootdse() -> None:
    with pytest.raises(CollectionError, match="required naming contexts"):
        EnvironmentDetector(EnvironmentDirectory(include_contexts=False), "example.test").detect()
