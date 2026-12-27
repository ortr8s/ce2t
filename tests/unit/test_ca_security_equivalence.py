import pytest
from impacket.ldap import ldaptypes
from test_ca_template_transport import reply, worker
from test_exploit_esc7 import (
    ACTOR_SID,
    BASE_VALUES,
    WITH_OFFICER,
    WITHOUT_OFFICER,
    FakeCATransport,
    _ca_ace,
    _ca_security,
    _context,
    _rollback_context,
)

from ce2t.application.exploit.esc7 import ExploitEsc7Service
from ce2t.application.exploit.rollback import RollbackService
from ce2t.codecs.ca_security import grant_officer


def reorder(data):
    descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR(data=data)
    descriptor["Dacl"].aces.reverse()
    return descriptor.getData()


@pytest.mark.parametrize("merged", [False, True])
@pytest.mark.parametrize("lost_ack", [False, True])
def test_normalized_grant_is_confirmed_and_reversible(tmp_path, monkeypatch, merged, lost_ack):
    from ce2t.exceptions import TransportError

    transport = FakeCATransport(WITHOUT_OFFICER)
    context = _context(tmp_path, dict(BASE_VALUES))

    def write(target, credentials, *, expected, security):
        transport.writes.append(security)
        transport.security = reorder(WITH_OFFICER if merged and len(transport.writes) == 1
                                     else security)
        if lost_ack:
            raise TransportError("Lost acknowledgement")
        return transport.security

    monkeypatch.setattr(transport, "write", write)
    try:
        assert ExploitEsc7Service(transport).run(context).status == "ok"
        assert context.workspace.open_ca_modifications()[0].state == "applied"
        result = RollbackService(transport_factory=lambda: transport).run(
            _rollback_context(context, "false")
        )
        assert result.status == "ok"
        assert transport.security == reorder(WITHOUT_OFFICER)
        assert len(transport.writes) == 2
        assert not context.workspace.open_ca_modifications()
    finally:
        context.workspace.close()


@pytest.mark.parametrize("merged", [False, True])
def test_worker_accepts_normalized_precondition_and_readback(monkeypatch, merged):
    target = grant_officer(WITHOUT_OFFICER, ACTOR_SID)
    observed = reorder(WITH_OFFICER if merged else target)
    result, dce = worker(
        monkeypatch, [reply(reorder(WITHOUT_OFFICER)), reply(), reply(observed)],
        property="security", expected=WITHOUT_OFFICER.hex(), security=target.hex(),
    )
    assert result == {"security": observed.hex(), "error": ""}
    assert len(dce.calls) == 3


@pytest.mark.parametrize("change", ["mask", "sid", "flags", "owner", "group", "control", "deny"])
def test_foreign_change_still_blocks_rollback(tmp_path, change):
    transport = FakeCATransport(WITHOUT_OFFICER)
    context = _context(tmp_path, dict(BASE_VALUES))
    try:
        ExploitEsc7Service(transport).run(context)
        descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR(data=transport.security)
        ace = descriptor["Dacl"].aces[-1]
        if change == "mask":
            ace["Ace"]["Mask"]["Mask"] |= 0x10
        elif change == "sid":
            ace["Ace"]["Sid"].fromCanonical("S-1-5-21-111-222-333-9999")
        elif change == "flags":
            ace["AceFlags"] = 8
        elif change in {"owner", "group"}:
            sid = ldaptypes.LDAP_SID()
            sid.fromCanonical(ACTOR_SID)
            descriptor["OwnerSid" if change == "owner" else "GroupSid"] = sid
        elif change == "control":
            descriptor["Control"] |= 0x1000
        else:
            ace["AceType"] = ldaptypes.ACCESS_DENIED_ACE.ACE_TYPE
        transport.security = descriptor.getData()
        result = RollbackService(transport_factory=lambda: transport).run(
            _rollback_context(context, "false")
        )
        assert result.status == "error"
        assert "rollback blocked" in " ".join(result.messages)
        assert len(transport.writes) == 1
        assert context.workspace.open_ca_modifications()[0].state == "restore_failed"
    finally:
        context.workspace.close()


def test_allow_deny_order_must_not_be_ignored(monkeypatch):
    allow = _ca_ace(ACTOR_SID, 2)
    deny = _ca_ace(ACTOR_SID, 2)
    deny["AceType"] = ldaptypes.ACCESS_DENIED_ACE.ACE_TYPE
    expected = _ca_security([deny, allow])
    result, dce = worker(
        monkeypatch, [reply(reorder(expected))], property="security",
        expected=expected.hex(), security=expected.hex(),
    )
    assert "write blocked" in result["error"]
    assert len(dce.calls) == 1


def test_worker_can_restore_a_normalized_record(monkeypatch):
    applied = grant_officer(WITHOUT_OFFICER, ACTOR_SID)
    observed = reorder(WITHOUT_OFFICER)
    result, dce = worker(
        monkeypatch, [reply(reorder(WITH_OFFICER)), reply(), reply(observed)],
        property="security", expected=applied.hex(), security=WITHOUT_OFFICER.hex(),
    )
    assert result == {"security": observed.hex(), "error": ""}
    assert len(dce.calls) == 3


def test_worker_rechecks_foreign_change_before_restore(monkeypatch):
    from test_exploit_esc7 import FOREIGN_SECURITY

    applied = grant_officer(WITHOUT_OFFICER, ACTOR_SID)
    result, dce = worker(
        monkeypatch, [reply(FOREIGN_SECURITY)], property="security",
        expected=applied.hex(), security=WITHOUT_OFFICER.hex(),
    )
    assert "write blocked" in result["error"]
    assert len(dce.calls) == 1


def test_comparison_preserves_sacl_and_accepts_component_relocation():
    import struct

    from ce2t.codecs.ca_security import same_security

    descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR(data=WITH_OFFICER)
    descriptor["Sacl"] = descriptor["Dacl"]
    descriptor["Control"] |= 0x10
    original = descriptor.getData()
    changed = ldaptypes.SR_SECURITY_DESCRIPTOR(data=original)
    changed["Sacl"].aces[0]["Ace"]["Mask"]["Mask"] |= 0x10
    assert not same_security(original, changed.getData())
    # Move the owner from the end to immediately after the descriptor header.
    owner = struct.unpack_from("<I", original, 4)[0]
    owner_bytes = original[owner:]
    relocated = bytearray(original[:20] + owner_bytes + original[20:owner])
    struct.pack_into("<I", relocated, 4, 20)
    for position in (8, 12, 16):
        offset = struct.unpack_from("<I", original, position)[0]
        if offset:
            struct.pack_into("<I", relocated, position, offset + len(owner_bytes))
    assert same_security(original, bytes(relocated))


def test_null_empty_and_malformed_descriptors_are_not_equivalent():
    from ce2t.codecs.ca_security import same_security

    assert not same_security(_ca_security([]), _ca_security([], dacl_present=False))
    assert not same_security(b"bad", b"bad")
