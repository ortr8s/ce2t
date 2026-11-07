class CE2TError(Exception):
    """Base error safe for presentation after redaction."""


class ConfigurationError(CE2TError):
    """Invalid operator-supplied configuration."""


class TransportError(CE2TError):
    """Directory connection or query failure."""


class ObjectExistsError(TransportError):
    """The object to create is already in the directory, so nothing was created."""


class ObjectMissingError(TransportError):
    """The object to act on is not in the directory."""


class CollectionError(CE2TError):
    """Required directory evidence could not be collected."""


class SecurityDescriptorParseError(CollectionError):
    """An untrusted security descriptor could not be normalized."""


class AnalysisError(CE2TError):
    """Normalized evidence could not be analyzed consistently."""


class WorkspaceError(CE2TError):
    """Workspace persistence failure."""
