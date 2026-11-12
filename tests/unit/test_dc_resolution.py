import socket

import pytest

from ce2t.application import dc_resolution
from ce2t.application.dc_resolution import resolve_domain_controller
from ce2t.exceptions import ConfigurationError, TransportError
from ce2t.transport.auth import ConnectionSettings
from ce2t.transport.interfaces import RawDirectoryEntry

IP = "192.0.2.10"
HOST = "dc02.lab.example"


class RootDSE:
    """Stand-in for the anonymous RootDSE read; records the settings it was called with."""

    def __init__(self, host=HOST, naming_context="DC=corp,DC=example", error=None):
        self.attributes = {"dnsHostName": [host], "defaultNamingContext": [naming_context]}
        self.error = error
        self.calls = []

    def __call__(self, settings):
        self.calls.append(settings)
        if self.error:
            raise TransportError(self.error)
        return RawDirectoryEntry(dn="", attributes=self.attributes, raw_attributes={})


@pytest.fixture
def forward(monkeypatch):
    calls = []
    table = {HOST: IP}

    def getaddrinfo(host, port, type=0):
        calls.append(host)
        if host not in table:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (table[host], 0))]

    monkeypatch.setattr(dc_resolution.socket, "getaddrinfo", getaddrinfo)
    return calls


def _settings(dc_ip="", dc_host_name="", domain="", use_ldaps=True, verify_tls=True):
    return ConnectionSettings(
        dc_ip=dc_ip,
        dc_host_name=dc_host_name,
        domain=domain,
        use_ldaps=use_ldaps,
        verify_tls=verify_tls,
    )


def test_explicit_values_are_used_without_lookups(forward) -> None:
    reader = RootDSE()
    settings = _settings(IP, "dc.other.example", "other.example")

    resolved, notes = resolve_domain_controller(settings, reader)

    assert resolved == settings
    assert notes == ()
    assert forward == reader.calls == []


@pytest.mark.parametrize("use_ldaps", [True, False])
def test_ip_only_reads_host_name_and_domain_from_root_dse(use_ldaps) -> None:
    reader = RootDSE(host=HOST + ".")

    resolved, notes = resolve_domain_controller(
        _settings(IP, use_ldaps=use_ldaps, verify_tls=False), reader
    )

    assert (resolved.dc_host_name, resolved.domain) == (HOST, "corp.example")
    assert notes == (
        f"DC_HOST_NAME from RootDSE of {IP}: {HOST}",
        f"DOMAIN from RootDSE of {IP}: corp.example",
    )
    assert reader.calls[0].dc_ip == IP
    assert reader.calls[0].use_ldaps is use_ldaps


def test_root_dse_naming_context_beats_host_name_suffix(forward) -> None:
    reader = RootDSE()

    resolved, notes = resolve_domain_controller(_settings(dc_host_name=HOST), reader)

    assert (resolved.dc_ip, resolved.domain) == (IP, "corp.example")
    assert reader.calls[0].dc_ip == IP
    assert notes == (
        f"DC_IP resolved from {HOST}: {IP}",
        f"DOMAIN from RootDSE of {IP}: corp.example",
    )


def test_explicit_domain_is_kept_when_root_dse_supplies_host_name() -> None:
    resolved, notes = resolve_domain_controller(
        _settings(IP, domain="lab.example", verify_tls=False), RootDSE()
    )

    assert (resolved.dc_host_name, resolved.domain) == (HOST, "lab.example")
    assert len(notes) == 1


def test_plain_ldap_with_domain_skips_unneeded_root_dse_read() -> None:
    reader = RootDSE()

    resolved, notes = resolve_domain_controller(
        _settings(IP, domain="lab.example", use_ldaps=False), reader
    )

    assert reader.calls == []
    assert resolved.dc_host_name == ""
    assert notes == ()


def test_unreadable_root_dse_falls_back_to_host_name_suffix_for_domain(forward) -> None:
    resolved, notes = resolve_domain_controller(
        _settings(dc_host_name=HOST), RootDSE(error="RootDSE read failed (OSError)")
    )

    assert resolved.domain == "lab.example"
    assert notes[-1] == f"DOMAIN derived from {HOST}: lab.example"


@pytest.mark.parametrize(
    ("settings", "reader", "message"),
    [
        (_settings(), RootDSE(), "Set DC_IP or DC_HOST_NAME"),
        (_settings("dc02"), RootDSE(), "DC_IP must be an IP address"),
        (_settings(dc_host_name="missing.lab.example"), RootDSE(), "did not resolve"),
        (
            _settings(IP, verify_tls=False),
            RootDSE(error="RootDSE read failed (OSError)"),
            r"from 192.0.2.10 \(RootDSE read failed \(OSError\)\); set DC_HOST_NAME",
        ),
        (_settings(IP, verify_tls=False), RootDSE(host=""), "could not be read"),
        (
            _settings(IP, use_ldaps=False),
            RootDSE(error="RootDSE read failed (OSError)"),
            r"DOMAIN could not be read from 192.0.2.10 \(RootDSE .*\); set DOMAIN",
        ),
        (_settings(IP, "dc02"), RootDSE(naming_context=""), "set DOMAIN"),
    ],
)
def test_unresolvable_settings_name_the_option_to_set(forward, settings, reader, message) -> None:
    with pytest.raises(ConfigurationError, match=message):
        resolve_domain_controller(settings, reader)


@pytest.mark.parametrize("domain", ["", "lab.example"])
def test_verified_ldaps_refuses_a_host_name_only_the_dc_could_supply(forward, domain) -> None:
    reader = RootDSE()

    with pytest.raises(ConfigurationError, match="Set DC_HOST_NAME.*or set TLS_VERIFY false"):
        resolve_domain_controller(_settings(IP, domain=domain), reader)

    assert forward == reader.calls == []
