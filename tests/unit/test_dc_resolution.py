import socket

import pytest

from ce2t.exceptions import ConfigurationError
from ce2t.transport import dc_resolution
from ce2t.transport.auth import ConnectionSettings
from ce2t.transport.dc_resolution import resolve_domain_controller

IP = "192.0.2.10"
HOST = "dc02.lab.example"


@pytest.fixture
def resolver(monkeypatch):
    """System resolver stand-in: records lookups and answers from the given tables."""
    calls = []
    forward = {HOST: IP}
    reverse = {IP: HOST}

    def getaddrinfo(host, port, type=0):
        calls.append(("forward", host))
        if host not in forward:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (forward[host], 0))]

    def gethostbyaddr(ip):
        calls.append(("ptr", ip))
        if ip not in reverse:
            raise socket.herror("no PTR")
        return reverse[ip], [], [ip]

    monkeypatch.setattr(dc_resolution.socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(dc_resolution.socket, "gethostbyaddr", gethostbyaddr)
    return calls, forward, reverse


def _settings(dc_ip="", dc_host_name="", domain="", use_ldaps=True):
    return ConnectionSettings(
        dc_ip=dc_ip, dc_host_name=dc_host_name, domain=domain, use_ldaps=use_ldaps
    )


def test_explicit_values_are_used_without_lookups(resolver) -> None:
    calls, _, _ = resolver
    settings = _settings(IP, "dc.other.example", "other.example")

    resolved, notes = resolve_domain_controller(settings)

    assert resolved == settings
    assert notes == ()
    assert calls == []


def test_ip_only_takes_host_name_and_domain_from_ptr(resolver) -> None:
    resolved, notes = resolve_domain_controller(_settings(IP))

    assert (resolved.dc_ip, resolved.dc_host_name, resolved.domain) == (IP, HOST, "lab.example")
    assert notes == (
        f"DC_HOST_NAME from PTR record of {IP}: {HOST}",
        f"DOMAIN derived from {HOST}: lab.example",
    )


def test_ptr_trailing_dot_is_dropped(resolver) -> None:
    _, _, reverse = resolver
    reverse[IP] = HOST + "."

    resolved, _ = resolve_domain_controller(_settings(IP))

    assert resolved.dc_host_name == HOST


def test_explicit_domain_is_not_replaced_by_ptr_suffix(resolver) -> None:
    resolved, notes = resolve_domain_controller(_settings(IP, domain="corp.example"))

    assert (resolved.dc_host_name, resolved.domain) == (HOST, "corp.example")
    assert len(notes) == 1


def test_host_name_only_resolves_address_and_domain_without_ptr(resolver) -> None:
    calls, _, _ = resolver

    resolved, notes = resolve_domain_controller(_settings(dc_host_name=HOST))

    assert (resolved.dc_ip, resolved.domain) == (IP, "lab.example")
    assert calls == [("forward", HOST)]
    assert notes[0] == f"DC_IP resolved from {HOST}: {IP}"


def test_plain_ldap_with_domain_skips_unneeded_ptr_lookup(resolver) -> None:
    calls, _, _ = resolver

    resolved, notes = resolve_domain_controller(
        _settings(IP, domain="lab.example", use_ldaps=False)
    )

    assert calls == []
    assert resolved.dc_host_name == ""
    assert notes == ()


@pytest.mark.parametrize(
    ("settings", "message"),
    [
        (_settings(), "Set DC_IP or DC_HOST_NAME"),
        (_settings("dc02"), "DC_IP must be an IP address"),
        (_settings(dc_host_name="missing.lab.example"), "did not resolve"),
        (_settings("192.0.2.99"), "No PTR record for 192.0.2.99; set DC_HOST_NAME"),
        (_settings("192.0.2.99", use_ldaps=False), "from a PTR record of 192.0.2.99; set DOMAIN"),
        (_settings(IP, "dc02"), "from host name dc02; set DOMAIN"),
    ],
)
def test_unresolvable_settings_name_the_option_to_set(resolver, settings, message) -> None:
    with pytest.raises(ConfigurationError, match=message):
        resolve_domain_controller(settings)
