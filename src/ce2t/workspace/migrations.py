"""Versioned SQL schemas for workspace migrations."""

SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS workspace (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS scan_runs (
    id TEXT PRIMARY KEY,
    captured_at TEXT NOT NULL,
    domain_name TEXT NOT NULL,
    source_dc TEXT NOT NULL,
    current_principal_sid TEXT NOT NULL,
    current_principal_name TEXT NOT NULL,
    complete INTEGER NOT NULL,
    collection_errors_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS principals (
    scan_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    sid TEXT NOT NULL,
    name TEXT NOT NULL,
    distinguished_name TEXT NOT NULL,
    principal_type TEXT NOT NULL,
    token_sids_json TEXT NOT NULL,
    privileged INTEGER NOT NULL,
    PRIMARY KEY (scan_id, sid)
);
CREATE TABLE IF NOT EXISTS certificate_authorities (
    scan_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    stable_id TEXT NOT NULL,
    name TEXT NOT NULL,
    dns_host_name TEXT NOT NULL,
    distinguished_name TEXT NOT NULL,
    PRIMARY KEY (scan_id, stable_id)
);
CREATE TABLE IF NOT EXISTS certificate_templates (
    scan_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    stable_id TEXT NOT NULL,
    name TEXT NOT NULL,
    display_name TEXT NOT NULL,
    distinguished_name TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    eku_oids_json TEXT NOT NULL,
    application_policy_oids_json TEXT NOT NULL,
    name_flags INTEGER NOT NULL,
    enrollment_flags INTEGER NOT NULL,
    authorized_signatures_required INTEGER NOT NULL,
    security_descriptor_json TEXT,
    PRIMARY KEY (scan_id, stable_id)
);
CREATE TABLE IF NOT EXISTS template_publications (
    scan_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    ca_id TEXT NOT NULL,
    template_id TEXT NOT NULL,
    PRIMARY KEY (scan_id, ca_id, template_id),
    FOREIGN KEY (scan_id, ca_id)
        REFERENCES certificate_authorities(scan_id, stable_id) ON DELETE CASCADE,
    FOREIGN KEY (scan_id, template_id)
        REFERENCES certificate_templates(scan_id, stable_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    scan_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    lifecycle TEXT NOT NULL,
    esc_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    exploitability TEXT NOT NULL,
    exploitability_reason TEXT NOT NULL,
    affected_object TEXT NOT NULL,
    affected_reference TEXT NOT NULL,
    description TEXT NOT NULL,
    remediation TEXT NOT NULL,
    prerequisites_json TEXT NOT NULL,
    exploit_module TEXT,
    UNIQUE (scan_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS findings_fingerprint_idx ON findings(fingerprint);
CREATE TABLE IF NOT EXISTS finding_evidence (
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    source_dn TEXT NOT NULL,
    attribute_name TEXT NOT NULL,
    observed_value TEXT NOT NULL,
    expected_secure_value TEXT NOT NULL,
    explanation TEXT NOT NULL,
    PRIMARY KEY (finding_id, ordinal)
);
CREATE TABLE IF NOT EXISTS module_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT REFERENCES scan_runs(id),
    module_name TEXT NOT NULL,
    status TEXT NOT NULL,
    redacted_options_json TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""

SCHEMA_V2 = """
CREATE TABLE IF NOT EXISTS domain_context (
    scan_id TEXT PRIMARY KEY REFERENCES scan_runs(id) ON DELETE CASCADE,
    forest_name TEXT NOT NULL,
    root_domain_naming_context TEXT NOT NULL,
    default_naming_context TEXT NOT NULL,
    configuration_naming_context TEXT NOT NULL,
    domain_sid TEXT NOT NULL,
    adcs_present INTEGER NOT NULL,
    strong_certificate_binding_enforcement INTEGER,
    certificate_mapping_methods INTEGER
);
CREATE TABLE IF NOT EXISTS principal_details (
    scan_id TEXT NOT NULL,
    sid TEXT NOT NULL,
    sam_account_name TEXT NOT NULL,
    user_principal_name TEXT NOT NULL,
    object_guid TEXT NOT NULL,
    PRIMARY KEY (scan_id, sid),
    FOREIGN KEY (scan_id, sid) REFERENCES principals(scan_id, sid) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS certificate_authority_details (
    scan_id TEXT NOT NULL,
    stable_id TEXT NOT NULL,
    published_template_names_json TEXT NOT NULL,
    ca_certificate_dn TEXT NOT NULL,
    enrollment_server_values_json TEXT NOT NULL,
    security_descriptor_json TEXT,
    PRIMARY KEY (scan_id, stable_id),
    FOREIGN KEY (scan_id, stable_id)
        REFERENCES certificate_authorities(scan_id, stable_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS certificate_template_details (
    scan_id TEXT NOT NULL,
    stable_id TEXT NOT NULL,
    private_key_flags INTEGER NOT NULL,
    minimum_key_size INTEGER NOT NULL,
    template_oid TEXT NOT NULL,
    ra_application_policy_oids_json TEXT NOT NULL,
    issuance_policy_oids_json TEXT NOT NULL,
    superseded_template_names_json TEXT NOT NULL,
    PRIMARY KEY (scan_id, stable_id),
    FOREIGN KEY (scan_id, stable_id)
        REFERENCES certificate_templates(scan_id, stable_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS enrollment_endpoints (
    scan_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    stable_id TEXT NOT NULL,
    ca_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    url TEXT NOT NULL,
    source TEXT NOT NULL,
    priority INTEGER,
    authentication TEXT NOT NULL,
    renewal_only INTEGER NOT NULL,
    reachable INTEGER,
    ntlm_enabled INTEGER,
    extended_protection INTEGER,
    rpc_packet_privacy_required INTEGER,
    PRIMARY KEY (scan_id, stable_id),
    FOREIGN KEY (scan_id, ca_id)
        REFERENCES certificate_authorities(scan_id, stable_id) ON DELETE CASCADE
);
"""

SCHEMA_V3 = """
CREATE TABLE IF NOT EXISTS ca_service_policies (
    scan_id TEXT NOT NULL,
    ca_id TEXT NOT NULL,
    policy_json TEXT NOT NULL,
    PRIMARY KEY (scan_id, ca_id),
    FOREIGN KEY (scan_id, ca_id)
        REFERENCES certificate_authorities(scan_id, stable_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS esc3_verification (
    scan_id TEXT PRIMARY KEY REFERENCES scan_runs(id) ON DELETE CASCADE,
    target_json TEXT,
    attributes_json TEXT NOT NULL,
    errors_json TEXT NOT NULL
);
"""

SCHEMA_V4 = """
CREATE TABLE IF NOT EXISTS pki_objects (
    scan_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    stable_id TEXT NOT NULL,
    name TEXT NOT NULL,
    distinguished_name TEXT NOT NULL,
    object_class TEXT NOT NULL,
    security_descriptor_json TEXT,
    PRIMARY KEY (scan_id, stable_id)
);
"""

SCHEMA_V5 = """
CREATE TABLE IF NOT EXISTS pki_object_details (
    scan_id TEXT NOT NULL,
    stable_id TEXT NOT NULL,
    oid TEXT NOT NULL,
    group_link_dn TEXT NOT NULL,
    PRIMARY KEY (scan_id, stable_id),
    FOREIGN KEY (scan_id, stable_id)
        REFERENCES pki_objects(scan_id, stable_id) ON DELETE CASCADE
);
"""

SCHEMA_V6 = """
CREATE TABLE IF NOT EXISTS finding_references (
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    path_ordinal INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    role TEXT NOT NULL,
    stable_id TEXT NOT NULL,
    name TEXT NOT NULL,
    distinguished_name TEXT NOT NULL,
    PRIMARY KEY (finding_id, path_ordinal, ordinal)
);
"""

SCHEMA_V7 = """
CREATE TABLE IF NOT EXISTS directory_modifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module_name TEXT NOT NULL,
    distinguished_name TEXT NOT NULL,
    object_name TEXT NOT NULL,
    original_json TEXT NOT NULL,
    applied_json TEXT NOT NULL,
    state TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS directory_modifications_open
    ON directory_modifications(distinguished_name, state);
"""

SCHEMA_V8 = """
ALTER TABLE directory_modifications
    ADD COLUMN operation TEXT NOT NULL DEFAULT 'modify';
"""

SCHEMA_V9 = """
CREATE TABLE IF NOT EXISTS ca_modifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module_name TEXT NOT NULL,
    ca_id TEXT NOT NULL,
    domain TEXT NOT NULL COLLATE NOCASE,
    ca_name TEXT NOT NULL COLLATE NOCASE,
    ca_host TEXT NOT NULL COLLATE NOCASE,
    address TEXT NOT NULL,
    actor_sid TEXT NOT NULL,
    original BLOB NOT NULL,
    applied BLOB NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('planned', 'applied', 'restored', 'restore_failed')),
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS ca_modifications_open
    ON ca_modifications(domain, ca_host, ca_name) WHERE state != 'restored';
"""

SCHEMA_V10 = """
BEGIN IMMEDIATE;
ALTER TABLE ca_modifications ADD COLUMN operation TEXT NOT NULL DEFAULT 'GRANT_OFFICER'
    CHECK(operation IN ('GRANT_OFFICER', 'PUBLISH_TEMPLATE'));
DROP INDEX ca_modifications_open;
CREATE UNIQUE INDEX ca_modifications_open
    ON ca_modifications(domain, ca_host, ca_name, operation) WHERE state != 'restored';
INSERT INTO schema_migrations(version) VALUES (10);
COMMIT;
"""

# References stop being grouped into paths: one scan assesses one CA, so a finding holds
# each referenced object once. Rows of the earlier paths are merged in their first order.
SCHEMA_V11 = """
BEGIN IMMEDIATE;
CREATE TABLE finding_references_v11 (
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    role TEXT NOT NULL,
    stable_id TEXT NOT NULL,
    name TEXT NOT NULL,
    distinguished_name TEXT NOT NULL,
    PRIMARY KEY (finding_id, ordinal)
);
INSERT INTO finding_references_v11
SELECT finding_id,
       ROW_NUMBER() OVER (
           PARTITION BY finding_id ORDER BY MIN(path_ordinal), MIN(ordinal)
       ) - 1,
       role, stable_id, MIN(name), MIN(distinguished_name)
FROM finding_references
GROUP BY finding_id, role, stable_id;
DROP TABLE finding_references;
ALTER TABLE finding_references_v11 RENAME TO finding_references;
INSERT INTO schema_migrations(version) VALUES (11);
COMMIT;
"""

# Index of the credential files modules wrote. It holds paths and whose they are, never
# the key, ticket or hash itself.
SCHEMA_V12 = """
CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    principal TEXT NOT NULL,
    module_name TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""

# The ESC3 represented subject is no longer an operator input kept beside a scan: the
# enrollment-agent ACL names its own subjects, so the scope is derived at analysis time.
SCHEMA_V13 = """
DROP TABLE IF EXISTS esc3_verification;
"""
