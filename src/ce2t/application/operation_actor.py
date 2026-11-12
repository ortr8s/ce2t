from __future__ import annotations

from ce2t.application.contract import ModuleRunContext
from ce2t.enumeration.principal_resolver import PrincipalResolver
from ce2t.exceptions import CollectionError, ConfigurationError, TransportError
from ce2t.models import DomainInfo, Principal


def resolve_operation_actor(context: ModuleRunContext, domain: DomainInfo) -> Principal:
    """Read the connected account and its current groups before planning a write."""
    if context.credentials is None:
        raise ConfigurationError("Resolving the operation actor needs the connected credentials")
    username = context.credentials.username
    context.progress(f"Refreshing the connected actor and group membership for {username}")
    try:
        actor, errors = PrincipalResolver(context.require_directory(), domain).resolve_current(
            username, require_token_groups=True
        )
    except (CollectionError, TransportError) as exc:
        raise ConfigurationError(f"The connected actor could not be resolved: {exc}") from exc
    if errors:
        raise ConfigurationError(
            f"The connected actor could not be resolved completely: {'; '.join(errors)}"
        )
    return actor
