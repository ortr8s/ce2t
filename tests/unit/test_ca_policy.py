import struct
import subprocess

import pytest
from conftest import DOMAIN_USERS_SID, USER_SID
from impacket.ldap.ldaptypes import LDAP_SID

from ce2t.analysis.ca_policy_access import (
    agent_subject_scope,
    ca_enrollment_access,
    ca_service_access,
)
from ce2t.codecs.ca_policy import parse_policy_acl, unpack_agent_rights
from ce2t.models.ca import CertificateAuthority
from ce2t.models.ca_policy import (
    AgentRestrictionObservation,
    CAServicePolicy,
    policy_from_dict,
    policy_to_dict,
)
from ce2t.models.finding import ExploitabilityStatus as Status
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.ca.policy import CAPolicyReader


def sid_bytes(sid):
    value = LDAP_SID()
    value.fromCanonical(sid)
    return value.getData()


def ace(sid=DOMAIN_USERS_SID, *, allow=True, mask=0x200, flags=0, subjects=None, template=""):
    kind = 0 if allow else 1
    body = struct.pack("<I", mask) + sid_bytes(sid)
    if subjects is not None:
        kind += 9
        body = struct.pack("<I", 0x10000) + sid_bytes(sid)
        body += struct.pack("<I", len(subjects)) + b"".join(sid_bytes(s) for s in subjects)
        body += (template + "\0").encode("utf-16-le")
    padding = (-(4 + len(body))) % 4
    body += b"\0" * padding
    return struct.pack("<BBH", kind, flags, 4 + len(body)) + body


def descriptor(*aces, null=False):
    header = struct.pack("<BBH4I", 1, 0, 0x8004, 0, 0, 0, 0 if null else 20)
    if null:
        return header
    data = b"".join(aces)
    return header + struct.pack("<BBHHH", 2, 0, 8 + len(data), len(aces), 0) + data


TOKEN = frozenset({USER_SID, DOMAIN_USERS_SID, "S-1-5-11", "S-1-1-0"})


@pytest.mark.parametrize(
    ("sd", "expected"),
    [
        (descriptor(ace()), True),
        (descriptor(ace(allow=False), ace()), False),
        (descriptor(ace(), ace(allow=False)), True),
        (descriptor(ace(flags=8)), False),
        (descriptor(), False),
        (descriptor(null=True), True),
        (descriptor(ace(mask=0x100)), False),
        (descriptor(ace(mask=0x10000000)), None),
        (descriptor(ace("S-1-5-32-555")), None),
        # An unresolved ACE only taints a later match of the opposite effect.
        (descriptor(ace("S-1-5-32-555"), ace()), True),
        (descriptor(ace("S-1-5-32-555", allow=False), ace()), None),
        (descriptor(ace("S-1-5-32-555"), ace(allow=False)), None),
        (descriptor(ace(mask=0x10000000), ace()), True),
        (descriptor(ace(mask=0x10000200)), True),
        (descriptor(ace("S-1-5-21-111-222-333-1101", mask=0x10000000)), False),
    ],
)
def test_ca_service_acl(sd, expected):
    assert ca_enrollment_access(sd, TOKEN) is expected


def scope(*rules, template="User", token=None):
    return agent_subject_scope(descriptor(*rules), token or TOKEN, template)


@pytest.mark.parametrize(
    ("agent", "subjects", "template", "allowed"),
    [
        (DOMAIN_USERS_SID, [DOMAIN_USERS_SID], "User", (DOMAIN_USERS_SID,)),
        (DOMAIN_USERS_SID, [DOMAIN_USERS_SID], "uSeR", (DOMAIN_USERS_SID,)),
        # An entry without a template name covers every template.
        (DOMAIN_USERS_SID, [DOMAIN_USERS_SID], "", (DOMAIN_USERS_SID,)),
        (DOMAIN_USERS_SID, [DOMAIN_USERS_SID], "OtherTemplate", ()),
        ('S-1-5-21-111-222-333-1101', [DOMAIN_USERS_SID], "User", ()),
        # The represented subject is read out, not matched against a supplied token.
        (DOMAIN_USERS_SID, ['S-1-5-21-111-222-333-1101'], "User", ('S-1-5-21-111-222-333-1101',)),
    ],
)
def test_scope_reads_subjects_for_the_agent_and_template(agent, subjects, template, allowed):
    result = scope(ace(agent, subjects=subjects, template=template))
    assert result.allowed == allowed
    assert result.uncertainties == ()


@pytest.mark.parametrize(
    "rules",
    [
        # An agent SID whose membership tokenGroups cannot settle may still apply.
        [ace('S-1-5-21-9-9-9-1101', subjects=[DOMAIN_USERS_SID], template="User")],
        # An undocumented empty subject array is not given a meaning.
        [ace(DOMAIN_USERS_SID, subjects=[], template="User")],
    ],
)
def test_scope_without_a_decidable_subject_is_unknown(rules):
    result = scope(*rules)
    assert result.allowed == ()
    assert result.uncertainties
    assert result.status is Status.UNKNOWN


def test_named_subject_survives_an_undecidable_entry():
    result = scope(
        ace('S-1-5-21-9-9-9-1101', subjects=[USER_SID], template="User"),
        ace(DOMAIN_USERS_SID, subjects=[DOMAIN_USERS_SID], template="User"),
    )
    assert result.allowed == (DOMAIN_USERS_SID,)
    assert result.uncertainties
    assert result.status is Status.EXPLOITABLE


@pytest.mark.parametrize(
    ("rules", "allowed"),
    [
        # The first applicable entry decides a subject, so a leading deny wins.
        (
            [
                ace(subjects=[DOMAIN_USERS_SID], allow=False, template="User"),
                ace(subjects=[DOMAIN_USERS_SID], template="User"),
            ],
            (),
        ),
        (
            [
                ace(subjects=[DOMAIN_USERS_SID], template="User"),
                ace(subjects=[DOMAIN_USERS_SID], allow=False, template="User"),
            ],
            (DOMAIN_USERS_SID,),
        ),
        ([ace(subjects=[USER_SID, DOMAIN_USERS_SID], template="User")],
         tuple(sorted((USER_SID, DOMAIN_USERS_SID)))),
        ([ace(subjects=[USER_SID], flags=8, template="User")], ()),
    ],
)
def test_scope_order_decides_each_subject_once(rules, allowed):
    assert scope(*rules).allowed == allowed


@pytest.mark.parametrize(
    ("rules", "unrestricted"),
    [
        ([ace(subjects=["S-1-1-0"], template="User")], True),
        ([ace(subjects=["S-1-5-11"], template="User")], True),
        ([ace(subjects=["S-1-1-0"], allow=False, template="User")], False),
        (
            [
                ace(subjects=["S-1-1-0"], allow=False, template="User"),
                ace(subjects=["S-1-1-0"], template="User"),
            ],
            False,
        ),
        ([ace(subjects=["S-1-1-0"], template="Other")], False),
    ],
)
def test_universal_subject_widens_the_scope_unless_denied_first(rules, unrestricted):
    assert scope(*rules).unrestricted is unrestricted


REPRESENTED = "S-1-5-21-111-222-333-1106"


def test_universal_deny_covers_subjects_it_does_not_name():
    result = scope(
        ace(subjects=["S-1-1-0"], allow=False, template="User"),
        ace(subjects=[REPRESENTED], template="User"),
    )
    assert result.allowed == ()
    assert result.status is Status.NOT_EXPLOITABLE


@pytest.mark.parametrize(
    "deny",
    [
        # A group may contain the later subject; tokenGroups of that subject are not read.
        ace(subjects=[DOMAIN_USERS_SID], allow=False, template="User"),
        # An agent whose membership is undecidable may be denied this subject.
        ace("S-1-5-21-9-9-9-1101", subjects=[REPRESENTED], allow=False, template="User"),
        ace(subjects=[], allow=False, template="User"),
    ],
)
def test_allow_after_an_unsettled_deny_is_not_claimed(deny):
    result = scope(deny, ace(subjects=[REPRESENTED], template="User"))
    assert result.allowed == ()
    assert result.status is Status.UNKNOWN


def test_another_agents_entry_leaves_the_scope_settled():
    result = scope(ace("S-1-5-21-111-222-333-1101", subjects=[], template="User"))
    assert result.uncertainties == ()
    assert result.status is Status.NOT_EXPLOITABLE


def test_empty_and_null_acl_are_distinct():
    empty = scope()
    assert empty.allowed == () and empty.status is Status.NOT_EXPLOITABLE
    null = agent_subject_scope(descriptor(null=True), TOKEN, "User")
    assert null.unrestricted is True and null.status is Status.EXPLOITABLE


@pytest.mark.parametrize("officers", [False, True])
@pytest.mark.parametrize("enabled", [False, True])
def test_csra_officer_and_agent_envelope(officers, enabled):
    agent_sd = descriptor(ace(subjects=[DOMAIN_USERS_SID], template="User"))
    data = descriptor() if officers else b""
    data += struct.pack("<I", int(enabled)) + (agent_sd if enabled else b"")
    assert unpack_agent_rights(data, officers) == (enabled, agent_sd if enabled else None)


@pytest.mark.parametrize("data", [b"", b"\0", b"\1\0\0\0", b"\0\0\0\0x"])
def test_malformed_agent_envelope_is_not_unrestricted(data):
    with pytest.raises(ValueError):
        unpack_agent_rights(data, False)


def test_truncations_and_unsupported_aces_rejected():
    sd = descriptor(ace(subjects=[DOMAIN_USERS_SID], template="User"))
    for end in range(len(sd)):
        with pytest.raises(ValueError):
            parse_policy_acl(sd[:end], agents=True)
    invalid = bytearray(sd)
    invalid[28] = 0x0B
    with pytest.raises(ValueError):
        parse_policy_acl(bytes(invalid), agents=True)
    with pytest.raises(ValueError):
        parse_policy_acl(sd)


def test_serialized_policy_preserves_unknown_and_false():
    for enabled in (None, False, True):
        policy = CAServicePolicy(
            security=descriptor(ace()),
            restrictions_enabled=enabled,
            officer_restrictions_enabled=enabled,
            agent_restrictions=descriptor(),
            errors=("unreadable field",),
            reader_identity="auditor@example.test",
            rrp_connection_status=0xC0000034,
            service_actions=("RemoteRegistry original state: stopped, startup_type=4",),
        )
        assert policy_from_dict(policy_to_dict(policy)) == policy


def test_rpc_worker_timeout_and_secret_channel(monkeypatch):
    credential = CredentialMaterial("operator", "private-test-value")
    ca = CertificateAuthority("ca", "CA", "ca.example.test", "", ())

    def timeout(argv, **kwargs):
        assert credential.secret not in " ".join(argv)
        assert credential.secret in kwargs["input"]
        assert kwargs["timeout"] == 30
        assert "shell" not in kwargs
        raise subprocess.TimeoutExpired(argv, 30)

    monkeypatch.setattr(subprocess, "run", timeout)
    policy = CAPolicyReader().collect(ca, "example.test", credential)
    assert policy.restrictions_enabled is None
    assert policy.security is None
    assert policy.errors == ("CA policy RPC timed out", "RRP: CA policy RPC timed out")


def test_absence_observation_roundtrips_but_old_errors_are_not_reinterpreted():
    policy = CAServicePolicy(
        restrictions_enabled=False,
        agent_restrictions_observation=AgentRestrictionObservation("RRP", "absent", 2),
    )
    assert policy_from_dict(policy_to_dict(policy)) == policy
    legacy = policy_from_dict({
        "errors": ["EnrollmentAgentRights unavailable (DCERPCSessionError, status 0x00000002)"]
    })
    assert legacy.restrictions_enabled is None
    assert legacy.agent_restrictions_observation is None
    assert legacy.officer_restrictions_enabled is None


def test_rpc_failure_does_not_echo_stderr(monkeypatch):
    def fail(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, "", "sensitive authentication details")

    monkeypatch.setattr(subprocess, "run", fail)
    ca = CertificateAuthority("ca", "CA", "ca.example.test", "", ())
    result = CAPolicyReader().collect(ca, "example.test", CredentialMaterial("u", "p"))
    assert "sensitive" not in str(result)
    assert result.restrictions_enabled is None


@pytest.mark.parametrize("username", ["operator", "different-upn@example.test"])
@pytest.mark.parametrize("method", ["password", "ntlm_hash"])
def test_rpc_auth_preserves_sam_and_full_upn(monkeypatch, username, method):
    from ce2t.transport.ca import csra_worker as ca_csra

    captured = {}

    def connect(address, **kwargs):
        captured.update(kwargs)
        raise RuntimeError("must not expose this secret-bearing exception")

    monkeypatch.setattr(ca_csra, "DCOMConnection", connect)
    secret = "test-password" if method == "password" else "a" * 32 + ":" + "b" * 32
    policy = ca_csra.collect(
        {
            "address": "ca.example.test",
            "ca_name": "CA",
            "domain": "example.test",
            "username": username,
            "secret": secret,
            "method": method,
        }
    )
    assert captured["username"] == username
    assert captured["domain"] == ("" if "@" in username else "example.test")
    if method == "password":
        assert captured["password"] == secret
        assert captured["nthash"] == ""
    else:
        assert captured["password"] == ""
        assert captured["lmhash"] == "a" * 32
        assert captured["nthash"] == "b" * 32
    assert secret not in str(policy)
    assert "secret-bearing" not in str(policy)


@pytest.mark.parametrize(
    ("module", "disposition", "default_module", "pending", "automatic"),
    [
        ("CertificateAuthority_MicrosoftDefault.Policy", 0x1, True, False, True),
        ("CertificateAuthority_MicrosoftDefault.Policy", 0x101, True, True, True),
        ("CertificateAuthority_MicrosoftDefault.Policy", 0x0, True, False, False),
        ("Custom.Policy", None, False, False, None),
    ],
)
def test_issuance_predicates_decode_request_disposition(
    module, disposition, default_module, pending, automatic
):
    policy = CAServicePolicy(policy_module=module, request_disposition=disposition)

    assert policy.uses_default_policy_module() is default_module
    assert policy.requires_pending_approval() is pending
    assert policy.issues_automatically() is automatic


def test_manage_ca_uses_the_same_ca_acl_rules_as_enrollment():
    from ce2t.models.constants import CA_ACCESS_ADMIN

    assert ca_service_access(descriptor(ace(mask=0x1)), TOKEN, CA_ACCESS_ADMIN) is True
    assert ca_service_access(descriptor(ace()), TOKEN, CA_ACCESS_ADMIN) is False
    denied = descriptor(ace(allow=False, mask=0x1), ace(mask=0x1))
    assert ca_service_access(denied, TOKEN, CA_ACCESS_ADMIN) is False
    local_group = descriptor(ace(sid="S-1-5-32-544", mask=0x1))
    assert ca_service_access(local_group, TOKEN, CA_ACCESS_ADMIN) is None


def test_edit_flags_roundtrip_and_legacy_rows_stay_unknown():
    policy = CAServicePolicy(edit_flags=0x0015014E)
    assert policy_from_dict(policy_to_dict(policy)) == policy
    assert policy.allows_requester_san() is True
    assert CAServicePolicy(edit_flags=0x0011014E).allows_requester_san() is False
    assert policy_from_dict({}).allows_requester_san() is None


@pytest.mark.parametrize(
    ("flags", "expected"),
    [(0x641, False), (0x441, True), (0x0, True), (0x449, False), (None, None)],
)
def test_interface_flags_roundtrip_and_decode_unencrypted_rpc(flags, expected):
    policy = CAServicePolicy(interface_flags=flags)
    assert policy_from_dict(policy_to_dict(policy)) == policy
    assert policy.accepts_unencrypted_rpc_requests() is expected
    assert policy_from_dict({}).accepts_unencrypted_rpc_requests() is None


def test_disabled_extensions_roundtrip_and_legacy_rows_stay_unknown():
    from ce2t.models.constants import SZOID_NTDS_CA_SECURITY_EXT

    policy = CAServicePolicy(disabled_extensions=(SZOID_NTDS_CA_SECURITY_EXT,))
    assert policy_from_dict(policy_to_dict(policy)) == policy
    assert policy.omits_security_extension() is True
    assert CAServicePolicy(disabled_extensions=()).omits_security_extension() is False
    assert policy_from_dict({}).omits_security_extension() is None


def _list_reply(vt, strings=()):
    from impacket.dcerpc.v5.dcom.oaut import BSTR, SAFEARRAYBOUND, VARENUM
    from impacket.dcerpc.v5.ndr import NULL

    from ce2t.transport.ca.csra_worker import GetConfigListResponse

    reply = GetConfigListResponse()
    reply["ORPCthat"]["flags"] = 0
    reply["ORPCthat"]["extensions"] = NULL
    variant = reply["pVariant"]
    for name in ("clSize", "rpcReserved", "wReserved1", "wReserved2", "wReserved3"):
        variant[name] = 0
    variant["vt"] = vt
    if vt & VARENUM.VT_ARRAY:
        variant["_varUnion"]["tag"] = VARENUM.VT_ARRAY
        array = variant["_varUnion"]["parray"]
        array["cDims"], array["fFeatures"], array["cbElements"], array["cLocks"] = 1, 0x100, 4, 0
        array["uArrayStructs"]["tag"] = VARENUM.VT_BSTR
        array["uArrayStructs"]["BstrStr"]["Size"] = len(strings)
        items = []
        for text in strings:
            item = BSTR()
            item["cBytes"], item["clSize"], item["asData"] = 2 * len(text), len(text), text
            items.append(item)
        array["uArrayStructs"]["BstrStr"]["aBstr"] = items
        bound = SAFEARRAYBOUND()
        bound["cElements"], bound["lLbound"] = len(strings), 0
        array["rgsabound"] = [bound]
    elif vt == VARENUM.VT_BSTR:
        variant["_varUnion"]["tag"] = VARENUM.VT_BSTR
        text = "\0".join(strings)
        value = variant["_varUnion"]["bstrVal"]
        value["cBytes"], value["clSize"], value["asData"] = 2 * len(text), len(text), text
    else:
        variant["_varUnion"]["tag"] = vt
    reply["ErrorCode"] = 0
    return GetConfigListResponse(reply.getData())["pVariant"]


# ICertAdminD2::GetConfigEntry replies captured from a Windows Server enterprise CA.
# Windows pads the conformant SAFEARRAY to its 8-byte alignment; impacket's own
# definition assumes 4, so these samples pin the layout the subclass corrects.
EMPTY_LIST_REPLY = (
    "000000000000000055736572000000000900000000000000082000000000000000200000"
    "d1f9537601000000010000000100800104000000000008000800000000000000d0c75276"
    "00000000000000000000000000000000"
)
FOUR_ITEM_LIST_REPLY = (
    "0000000000000000557365729b2607363f00000000000000082000000000000000200000"
    "91ef53760100000001000000010080010400000000000800080000000400000030db5376"
    "040000000000000004000000010000000100000001000000010000003400000068000000"
    "3400000031003a0043003a005c00570069006e0064006f00770073005c00730079007300"
    "740065006d00330032005c0043006500720074005300720076005c004300650072007400"
    "45006e0072006f006c006c005c00250031005f0025003300250034002e00630072007400"
    "3f0000007e0000003f00000033003a006c006400610070003a002f002f002f0043004e00"
    "3d00250037002c0043004e003d004100490041002c0043004e003d005000750062006c00"
    "6900630020004b00650079002000530065007200760069006300650073002c0043004e00"
    "3d00530065007200760069006300650073002c0025003600250031003100000022000000"
    "440000002200000030003a0068007400740070003a002f002f00250031002f0043006500"
    "7200740045006e0072006f006c006c002f00250031005f0025003300250034002e006300"
    "7200740022000000440000002200000030003a00660069006c0065003a002f002f002500"
    "31002f00430065007200740045006e0072006f006c006c002f00250031005f0025003300"
    "250034002e0063007200740000000000"
)


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        (EMPTY_LIST_REPLY, ()),
        (
            FOUR_ITEM_LIST_REPLY,
            (
                "1:C:\\Windows\\system32\\CertSrv\\CertEnroll\\%1_%3%4.crt",
                "3:ldap:///CN=%7,CN=AIA,CN=Public Key Services,CN=Services,%6%11",
                "0:http://%1/CertEnroll/%1_%3%4.crt",
                "0:file://%1/CertEnroll/%1_%3%4.crt",
            ),
        ),
    ],
)
def test_csra_multi_string_decodes_captured_ca_replies(reply, expected):
    from ce2t.transport.ca.csra_worker import GetConfigListResponse, string_list

    parsed = GetConfigListResponse(bytes.fromhex(reply))
    assert string_list(parsed["pVariant"]) == expected
    assert int(parsed["ErrorCode"]) == 0


@pytest.mark.parametrize(("vt", "strings"), [(0x0008, ("2.5.29.17",)), (0x0000, ())])
def test_csra_single_string_and_empty_variants_decode(vt, strings):
    from ce2t.transport.ca.csra_worker import string_list

    assert string_list(_list_reply(vt, strings)) == strings


def test_csra_multi_string_rejects_other_variant_types():
    from ce2t.transport.ca.csra_worker import string_list

    with pytest.raises(ValueError):
        string_list({"vt": 3})


DOMAIN_ADMINS = "S-1-5-21-111-222-333-512"


def test_universal_allow_survives_a_group_deny_except_for_its_members():
    result = scope(
        ace(subjects=[DOMAIN_ADMINS], allow=False, template="User"),
        ace(subjects=["S-1-1-0"], template="User"),
        ace(subjects=[REPRESENTED], allow=False, template="User"),
    )
    assert result.status is Status.EXPLOITABLE
    assert result.except_members_of == (DOMAIN_ADMINS,)


def test_universal_allow_after_a_possibly_universal_deny_is_not_claimed():
    result = scope(
        ace("S-1-5-21-9-9-9-1101", subjects=["S-1-1-0"], allow=False, template="User"),
        ace(subjects=["S-1-1-0"], template="User"),
    )
    assert result.status is Status.UNKNOWN
