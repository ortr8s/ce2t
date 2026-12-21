"""The represented account's subject requirements, checked where a request names it."""
from dataclasses import replace

import pytest
from conftest import snapshot_factory, track_workspace

from ce2t.application.contract import ModuleRunContext
from ce2t.application.represented_account import (
    missing_subject_attributes,
    represented_account_warnings,
)
from ce2t.exceptions import CollectionError
from ce2t.models.constants import (
    CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL,
    CT_FLAG_SUBJECT_ALT_REQUIRE_UPN,
)
from ce2t.transport.interfaces import RawDirectoryEntry
from ce2t.workspace.store import WorkspaceStore

TEMPLATE = "ESC1"


class AccountDirectory:
    connected = True
    security_summary = "fixture"

    def __init__(self, attributes=None, *, count=1, failure=None) -> None:
        self.attributes = attributes if attributes is not None else {}
        self.count = count
        self.failure = failure
        self.filters: list[str] = []

    def connect(self) -> None:
        pass

    def close(self) -> None:
        pass

    def search(self, base, ldap_filter, attributes, *, scope="SUBTREE"):
        self.filters.append(ldap_filter)
        if self.failure is not None:
            raise self.failure
        entry = RawDirectoryEntry(
            dn="CN=Target,CN=Users,DC=example,DC=test",
            attributes=dict(self.attributes),
            raw_attributes={},
        )
        return [entry] * self.count


def context(tmp_path, directory, *, name_flags=CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL):
    snapshot = snapshot_factory()
    snapshot = replace(
        snapshot,
        certificate_templates=(
            replace(snapshot.certificate_templates[0], name_flags=name_flags),
        ),
    )
    workspace = track_workspace(WorkspaceStore(tmp_path / "ws").open("lab"))
    workspace.save_assessment(snapshot, [], "scan/all")
    return ModuleRunContext(
        directory=directory,
        domain="example.test",
        username="operator@example.test",
        workspace=workspace,
    )


def test_missing_attribute_is_reported_as_a_warning(tmp_path):
    directory = AccountDirectory({"mail": ""})
    warnings = represented_account_warnings(
        context(tmp_path, directory), TEMPLATE, "EXAMPLE\\target"
    )
    assert len(warnings) == 1
    assert "target has no mail" in warnings[0]
    # The account is looked up by sAMAccountName or UPN, with the domain prefix dropped.
    assert "sAMAccountName=target" in directory.filters[0]


def test_present_attribute_warns_about_nothing(tmp_path):
    run = context(tmp_path, AccountDirectory({"mail": "target@example.test"}))
    assert represented_account_warnings(run, TEMPLATE, "EXAMPLE\\target") == ()


def test_template_without_subject_requirements_reads_no_account(tmp_path):
    directory = AccountDirectory({"mail": ""})
    run = context(tmp_path, directory, name_flags=0)
    assert represented_account_warnings(run, TEMPLATE, "EXAMPLE\\target") == ()
    assert directory.filters == []


@pytest.mark.parametrize(
    ("directory", "fragment"),
    [
        (AccountDirectory(count=0), "did not resolve to exactly one"),
        (AccountDirectory(count=2), "did not resolve to exactly one"),
        (
            AccountDirectory(failure=CollectionError("LDAP unavailable")),
            "could not be read from the directory",
        ),
    ],
)
def test_unreadable_account_warns_without_failing(tmp_path, directory, fragment):
    run = context(tmp_path, directory)
    warnings = represented_account_warnings(run, TEMPLATE, "EXAMPLE\\target")
    assert len(warnings) == 1
    assert fragment in warnings[0]


@pytest.mark.parametrize(
    ("requester", "directory_factory"),
    [
        ("", lambda: AccountDirectory({"mail": ""})),
        ("EXAMPLE\\target", lambda: None),
    ],
)
def test_no_account_or_no_session_checks_nothing(tmp_path, requester, directory_factory):
    run = context(tmp_path, directory_factory())
    assert represented_account_warnings(run, TEMPLATE, requester) == ()


def test_unknown_template_checks_nothing(tmp_path):
    run = context(tmp_path, AccountDirectory({"mail": ""}))
    assert represented_account_warnings(run, "NotCollected", "EXAMPLE\\target") == ()


def test_requirements_cover_each_subject_attribute():
    template = replace(
        snapshot_factory().certificate_templates[0],
        name_flags=CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL | CT_FLAG_SUBJECT_ALT_REQUIRE_UPN,
    )
    assert missing_subject_attributes(template, {}) == ("mail", "userPrincipalName")
    assert missing_subject_attributes(template, {"mail": "a@b", "userPrincipalName": "a@b"}) == ()
    assert missing_subject_attributes(replace(template, name_flags=0), {}) == ()
