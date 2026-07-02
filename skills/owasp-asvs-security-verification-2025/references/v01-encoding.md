# V1: Encoding and Sanitization — Full Requirements

## Documentation Requirements

Document the encoding and sanitization strategy, including:
- Which output contexts exist in the application (HTML, JavaScript, CSS, URL, SQL, XML, LDAP)
- Which encoding library or framework feature handles each context
- How user-supplied rich text/HTML is sanitized

## Requirements

### V1.1 — Output Encoding

| ID | Level | Requirement |
|----|-------|------------|
| V1.1.1 | L1 | Output is encoded for the correct interpreter context (HTML entity encoding, JavaScript encoding, CSS encoding, URL encoding) |
| V1.1.2 | L1 | Framework auto-escaping is enabled for template rendering |
| V1.1.3 | L2 | Context-aware encoding is verified through automated tests |
| V1.1.4 | L2 | Encoding is applied at the point of output, not at input |

### V1.2 — HTML Sanitization

| ID | Level | Requirement |
|----|-------|------------|
| V1.2.1 | L1 | HTML sanitization uses a well-tested library (DOMPurify, Bleach, HtmlSanitizer) |
| V1.2.2 | L1 | Regex-based HTML sanitization is not used |
| V1.2.3 | L2 | Rich text content is sanitized via an allow-list of permitted tags and attributes |
| V1.2.4 | L3 | Sanitization configuration is centralized and version-controlled |

### V1.3 — Database Query Safety

| ID | Level | Requirement |
|----|-------|------------|
| V1.3.1 | L1 | Parameterized queries or ORM methods are used for all database access |
| V1.3.2 | L1 | String concatenation is never used to construct SQL queries with user input |
| V1.3.3 | L2 | Stored procedures use parameterized inputs |
| V1.3.4 | L3 | SAST rules enforce parameterized query usage |

## Verification Methods

- SAST scanning for injection patterns (string concatenation in queries, unencoded output)
- Manual code review of output rendering and database query construction
- DAST scanning with injection payloads in all input fields
- Framework configuration audit (auto-escaping enabled, CSP deployed)
