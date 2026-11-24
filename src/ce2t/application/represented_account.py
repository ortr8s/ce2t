"""Subject attributes an on-behalf-of request's account must carry for its template."""
from __future__ import annotations

from collections.abc import Mapping

from ldap3.utils.conv import escape_filter_chars

from ce2t.application.contract import ModuleRunContext
from ce2t.enumeration.normalization import string_value
from ce2t.exceptions import CE2TError
from ce2t.models import CertificateTemplate
from ce2t.models.constants import (
    CT_FLAG_SUBJECT_ALT_REQUIRE_DNS,
    CT_FLAG_SUBJECT_ALT_REQUIRE_DOMAIN_DNS,
    CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL,
    CT_FLAG_SUBJECT_ALT_REQUIRE_UPN,
    CT_FLAG_SUBJECT_REQUIRE_COMMON_NAME,
    CT_FLAG_SUBJECT_REQUIRE_DNS_AS_CN,
    CT_FLAG_SUBJECT_REQUIRE_EMAIL,
)

_SUBJECT_REQUIREMENTS: tuple[tuple[int, str], ...] = (
    (CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL | CT_FLAG_SUBJECT_REQUIRE_EMAIL, "mail"),
    (
        CT_FLAG_SUBJECT_ALT_REQUIRE_DNS
        | CT_FLAG_SUBJECT_REQUIRE_DNS_AS_CN
        | CT_FLAG_SUBJECT_ALT_REQUIRE_DOMAIN_DNS,
        "dNSHostName",
    ),
    (CT_FLAG_SUBJECT_ALT_REQUIRE_UPN, "userPrincipalName"),
    (CT_FLAG_SUBJECT_REQUIRE_COMMON_NAME, "cn"),
)
SUBJECT_ATTRIBUTES: tuple[str, ...] = tuple(name for _, name in _SUBJECT_REQUIREMENTS)


def missing_subject_attributes(
    template: CertificateTemplate, attributes: Mapping[str, str]
) -> tuple[str, ...]:
    """Attributes the template builds the subject from that the account leaves empty."""
    return tuple(
        name
        for mask, name in _SUBJECT_REQUIREMENTS
        if template.name_flags & mask and not attributes.get(name)
    )


def represented_account_warnings(
    context: ModuleRunContext, template_name: str, requester: str
) -> tuple[str, ...]:
    """Warn when the on-behalf-of account cannot satisfy the template's subject build.

    Never fatal: the CA, not this tool, decides the request, and a directory that cannot be
    read here is a gap in the warning rather than a reason to withhold the request.
    """
    account = requester.split("\\")[-1].strip()
    snapshot = context.workspace.latest_snapshot()
    if context.directory is None or snapshot is None or not account:
        return ()
    template = next(
        (
            item
            for item in snapshot.certificate_templates
            if item.name.casefold() == template_name.casefold()
        ),
        None,
    )
    if template is None or not missing_subject_attributes(template, {}):
        return ()
    escaped = escape_filter_chars(account)
    try:
        entries = context.directory.search(
            snapshot.domain.default_naming_context,
            f"(&(objectClass=user)(|(sAMAccountName={escaped})(userPrincipalName={escaped})))",
            SUBJECT_ATTRIBUTES,
        )
    except CE2TError as exc:
        return (
            f"{account} could not be read from the directory ({exc}); the subject "
            f"attributes {template.display_name} requires were not checked",
        )
    if len(entries) != 1:
        return (
            f"{account} did not resolve to exactly one directory account; the subject "
            f"attributes {template.display_name} requires were not checked",
        )
    present = {name: string_value(entries[0].value(name)) for name in SUBJECT_ATTRIBUTES}
    missing = missing_subject_attributes(template, present)
    if missing:
        return (
            f"{account} has no {', '.join(missing)}; {template.display_name} builds the "
            "subject from those attributes and the CA may refuse the request",
        )
    return ()
