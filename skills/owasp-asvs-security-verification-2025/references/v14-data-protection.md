# V14: Data Protection — Full Requirements

## Documentation Requirements

Document the data protection strategy, including:
- Data classification scheme and sensitivity levels
- PII inventory and processing purposes
- Retention policies per data category
- Data subject rights fulfillment procedures (access, deletion, portability)

## Requirements

### V14.1 — Data Classification

| ID | Level | Requirement |
|----|-------|------------|
| V14.1.1 | L1 | Sensitive data is identified and classified (PII, PHI, financial, credentials, internal) |
| V14.1.2 | L2 | Data classification is applied consistently across all storage locations |
| V14.1.3 | L2 | Classification labels propagate to derived data (copies, backups, exports, logs) |
| V14.1.4 | L3 | Automated data classification scanning identifies unclassified sensitive data |

### V14.2 — Data Minimization

| ID | Level | Requirement |
|----|-------|------------|
| V14.2.1 | L1 | PII is not logged, cached, or stored beyond what is necessary for the stated purpose |
| V14.2.2 | L1 | Sensitive data in HTTP responses includes appropriate cache-control headers (no-store for sensitive data) |
| V14.2.3 | L1 | Autocomplete is disabled on forms collecting sensitive data |
| V14.2.4 | L2 | Data collection is limited to what is necessary for the stated processing purpose |
| V14.2.5 | L2 | Sensitive data is masked or redacted in UI displays (e.g., show last 4 digits of SSN) |

### V14.3 — Data Retention and Deletion

| ID | Level | Requirement |
|----|-------|------------|
| V14.3.1 | L2 | Retention policies are defined for all data categories |
| V14.3.2 | L2 | Retention policies are enforced automatically (data is purged on schedule) |
| V14.3.3 | L2 | Data subject deletion requests can be fulfilled across all storage locations |
| V14.3.4 | L3 | Deletion verification confirms data is removed from backups, caches, and derived artifacts |

### V14.4 — Data at Rest

| ID | Level | Requirement |
|----|-------|------------|
| V14.4.1 | L2 | Sensitive data is encrypted at rest |
| V14.4.2 | L2 | Encryption keys for data at rest are managed separately from the encrypted data |
| V14.4.3 | L3 | Field-level or column-level encryption is used for the most sensitive data elements |

### V14.5 — Privacy Controls

| ID | Level | Requirement |
|----|-------|------------|
| V14.5.1 | L1 | Server-side data is the authoritative source — client-side data is never trusted as definitive |
| V14.5.2 | L2 | Privacy notices describe data collection, processing, and sharing accurately |
| V14.5.3 | L2 | Consent is obtained before processing personal data for purposes beyond the original collection purpose |
| V14.5.4 | L3 | Data lineage is tracked — which systems processed which personal data, when, and why |
| V14.5.5 | L3 | Data protection impact assessments (DPIAs) are conducted for high-risk processing |

## Verification Methods

- Audit data classification coverage (are all sensitive data stores classified?)
- Review log files for PII leakage
- Verify cache-control headers on sensitive responses
- Test data deletion workflows end-to-end (including backups and caches)
- Verify encryption at rest for sensitive data stores
- Review privacy notices against actual data collection practices
