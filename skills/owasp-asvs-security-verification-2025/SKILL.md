---
name: owasp-asvs-security-verification-2025
description: "Generate security verification checklists from OWASP ASVS 5.0. Covers 17 chapters and ~350 testable requirements across three verification levels — encoding, validation, frontend security, APIs, file handling, authentication, sessions, authorization, tokens, OAuth/OIDC, cryptography, secure communication, configuration, data protection, secure coding, logging, and WebRTC. Use when verifying security requirements, preparing for audits, or building security checklists for features."
---

# OWASP Application Security Verification Standard (ASVS) 5.0

The ASVS turns "what should I worry about?" into "what should I verify and how?" It defines ~350 testable security requirements across 17 chapters, organized into three verification levels. Use this skill to generate security checklists for specific features, verify your implementation against the standard, or prepare for a security audit.

**Level 1 (L1)**: Minimum security for all applications. Low-assurance verification achievable with automated tools and penetration testing.

**Level 2 (L2)**: Recommended for applications that handle sensitive data. Requires security controls appropriate for most applications and defends against the majority of application security risks.

**Level 3 (L3)**: Required for critical applications — those handling high-value transactions, sensitive health data, or critical infrastructure. Demands defense-in-depth, strong cryptographic controls, and formal security verification.

---

## Information Gathering

**Before producing guidance, ask targeted questions to tailor the output.**

### Determine the user's goal first

Ask: *"Are you looking for (a) a security checklist for a specific feature or chapter, (b) a full application verification against the ASVS, or (c) help understanding specific requirements?"*

---

### If (a) — Feature or chapter checklist

1. **Feature area** — "What are you building or verifying? (authentication, session management, file upload, API endpoint, crypto, data protection, etc.)" Map to the relevant ASVS chapter(s).
2. **Verification level** — "What level are you targeting? L1 for minimum, L2 for sensitive data, L3 for critical systems."
3. **Tech stack** — "What framework and language? This helps me give framework-specific guidance."
4. **Existing controls** — "What security controls are already in place for this feature?"

---

### If (b) — Full application verification

1. **Scope** — "Are we verifying the full application or specific components?"
2. **Target level** — "What ASVS level are you targeting? L1, L2, or L3?"
3. **Architecture** — "Describe your application architecture, authentication model, and data sensitivity."
4. **Compliance context** — "Is this verification for internal assurance, a customer audit, or regulatory compliance?"
5. **Chapters to prioritize** — "Are there specific chapters (auth, crypto, data protection) you want to focus on first?"

---

### If (c) — Understanding specific requirements

1. **Requirement ID(s)** — "Which requirement(s) are you looking at? (e.g., V6.2.1, V11.1.3)"
2. **Context** — "What prompted this question? Implementation, audit finding, or design review?"

---

### General guidance fallback

If the user can't answer intake questions, default to L1 requirements for the relevant chapter(s) and note: *"These are L1 (minimum) requirements. With more context about your application's risk profile, I can recommend L2 or L3 controls where appropriate."*

---

## Output Constraints

- **No time estimates.** Use sequential phases without durations.
- **No dollar amounts.** Focus on requirements and verification methods.
- **Always cite requirement IDs** (e.g., V6.2.1) when referencing specific requirements.
- **Clearly label the verification level** (L1, L2, or L3) for each requirement.

---

## Quick Reference: ASVS 5.0 Chapters

| Chapter | Name | Key Focus |
|---------|------|-----------|
| V1 | Encoding and Sanitization | Output encoding, injection prevention, content sanitization |
| V2 | Validation and Business Logic | Input validation, business rule enforcement, anti-automation |
| V3 | Web Frontend Security | CSP, DOM security, browser-side protections |
| V4 | API and Web Service | API authentication, schema validation, GraphQL/REST security |
| V5 | File Handling | Upload validation, storage security, path traversal prevention |
| V6 | Authentication | Password policy, credential storage, MFA, recovery flows |
| V7 | Session Management | Session lifecycle, cookie security, timeout, concurrent sessions |
| V8 | Authorization | RBAC/ABAC, least privilege, resource-level access control |
| V9 | Self-Contained Tokens | JWT security, token validation, claim verification |
| V10 | OAuth and OIDC | OAuth 2.0 flows, PKCE, token handling, scope management |
| V11 | Cryptography | Algorithm selection, key management, random number generation |
| V12 | Secure Communication | TLS configuration, certificate validation, HSTS |
| V13 | Configuration | Security headers, environment separation, secret management |
| V14 | Data Protection | PII handling, data classification, privacy controls, retention |
| V15 | Secure Coding and Architecture | Dependency management, memory safety, component isolation |
| V16 | Security Logging and Error Handling | Audit logging, error handling, log protection |
| V17 | WebRTC | Peer connection security, media stream protection, signaling security |

---

## Chapter Details

### V1: Encoding and Sanitization

Prevents injection attacks by ensuring all output is correctly encoded for its context and all user-supplied content is sanitized.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | All output is encoded appropriate to the interpreter context (HTML, JavaScript, CSS, URL, SQL, XML, LDAP) |
| L1 | HTML sanitization uses a well-tested library (DOMPurify, Bleach) — never regex-based sanitization |
| L1 | Application uses parameterized queries or ORM for all database access |
| L2 | Context-aware encoding is applied automatically by the framework (auto-escaping enabled) |
| L2 | Rich text input is sanitized via an allow-list of permitted HTML tags and attributes |
| L3 | Output encoding is verified through automated tests covering all output contexts |

See also: [Full requirements list](./references/v01-encoding.md)

---

### V2: Validation and Business Logic

Ensures all input is validated and business rules are enforced server-side.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | All input is validated for type, length, range, and format on the server side |
| L1 | Structured data (JSON, XML) is validated against a defined schema |
| L1 | Business logic limits are enforced server-side (not just in the UI) |
| L2 | Allow-list validation is preferred over deny-list |
| L2 | Anti-automation controls protect sensitive business flows |
| L3 | Input validation failures are logged with sufficient context for investigation |

See also: [Full requirements list](./references/v02-validation.md)

---

### V3: Web Frontend Security

Browser-side protections against XSS, clickjacking, and other client-side attacks.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | Content Security Policy (CSP) is deployed and restricts inline scripts |
| L1 | X-Frame-Options or CSP frame-ancestors prevents clickjacking |
| L1 | Subresource Integrity (SRI) is used for third-party scripts and stylesheets |
| L2 | CSP is in enforcing mode (not report-only) with a restrictive policy |
| L2 | DOM-based XSS sinks are avoided or protected with trusted types |
| L3 | Trusted Types API is enforced to prevent DOM XSS |

See also: [Full requirements list](./references/v03-frontend.md)

---

### V4: API and Web Service

Security requirements specific to API endpoints.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | All API endpoints require authentication (unless explicitly public) |
| L1 | API input is validated against a schema (OpenAPI, GraphQL schema) |
| L1 | API responses use explicit schemas — no raw database object serialization |
| L2 | GraphQL introspection is disabled in production |
| L2 | GraphQL query depth and complexity limits are enforced |
| L2 | Rate limiting is applied per endpoint based on sensitivity |
| L3 | API schema validation rejects unexpected fields (strict mode) |

See also: [Full requirements list](./references/v04-api.md)

---

### V5: File Handling

Secure file upload, storage, and retrieval.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | File type is validated by content inspection (magic bytes), not just extension |
| L1 | Uploaded files are stored outside the web root |
| L1 | File paths are constructed server-side — user input never controls file paths directly |
| L1 | Maximum file size limits are enforced |
| L2 | Antivirus/malware scanning is applied to uploaded files |
| L2 | Files are served with Content-Disposition: attachment and correct Content-Type |
| L3 | File metadata is stripped before storage (EXIF, document properties) |

See also: [Full requirements list](./references/v05-files.md)

---

### V6: Authentication

Password policy, credential storage, multi-factor authentication, and recovery flows.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | Passwords are at least 8 characters with no maximum below 64 characters |
| L1 | Passwords are checked against a list of breached passwords |
| L1 | Passwords are hashed with Argon2id, bcrypt, or scrypt with appropriate work factors |
| L1 | Authentication failures return generic messages (don't reveal whether username or password was wrong) |
| L2 | MFA is available for all accounts and required for administrative access |
| L2 | Password recovery uses secure, time-limited, single-use tokens |
| L3 | Hardware-based authentication (WebAuthn/FIDO2) is supported |
| L3 | Credential stuffing protections are active (breached credential detection, device fingerprinting) |

See also: [Full requirements list](./references/v06-authentication.md)

---

### V7: Session Management

Session lifecycle, cookie security, and session isolation.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | Session tokens are generated with a cryptographically secure PRNG (≥128 bits of entropy) |
| L1 | Session cookies use Secure, HttpOnly, and SameSite attributes |
| L1 | Session ID is rotated after successful login |
| L1 | Sessions are invalidated server-side on logout |
| L2 | Absolute and idle session timeouts are enforced |
| L2 | Concurrent session limits are enforced where appropriate |
| L3 | Session tokens are bound to device/client characteristics |

See also: [Full requirements list](./references/v07-sessions.md)

---

### V8: Authorization

Access control models, resource-level enforcement, and privilege management.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | Access control is enforced server-side on every request |
| L1 | Deny by default — access requires an explicit grant |
| L1 | Users can only access their own data (ownership enforcement) |
| L2 | RBAC or ABAC is implemented consistently across the application |
| L2 | Administrative functions are restricted to administrative roles |
| L3 | Authorization decisions are logged for audit purposes |
| L3 | Time-limited, scoped access grants are supported for sensitive operations |

See also: [Full requirements list](./references/v08-authorization.md)

---

### V9: Self-Contained Tokens

JWT and other self-contained token security.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | JWT signature is verified using a trusted key; `alg: none` is rejected |
| L1 | Token expiration (`exp`) is validated and enforced |
| L1 | Issuer (`iss`) and audience (`aud`) claims are validated |
| L2 | Tokens use asymmetric algorithms (RS256, ES256) for cross-service verification |
| L2 | Sensitive data is not stored in JWT claims (they are base64-encoded, not encrypted) |
| L3 | Token revocation is supported (deny-list or short-lived tokens with refresh rotation) |

See also: [Full requirements list](./references/v09-tokens.md)

---

### V10: OAuth and OIDC

OAuth 2.0 and OpenID Connect implementation security.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | Authorization Code flow is used (not Implicit flow) |
| L1 | PKCE is required for public clients (SPAs, mobile apps) |
| L1 | Redirect URIs are validated against a strict allow-list |
| L2 | Access tokens are short-lived; refresh tokens are rotated on use |
| L2 | Scopes are minimized to the permissions actually needed |
| L2 | State parameter is used and validated to prevent CSRF |
| L3 | DPoP (Demonstration of Proof-of-Possession) or mTLS sender-constrains tokens |

See also: [Full requirements list](./references/v10-oauth.md)

---

### V11: Cryptography

Algorithm selection, key management, and random number generation.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | Only NIST-approved or equivalent algorithms are used (AES-256, SHA-256+, RSA-2048+, ECDSA P-256+) |
| L1 | Cryptographic keys are not hardcoded in source code |
| L1 | Random numbers are generated using a cryptographically secure PRNG |
| L2 | Deprecated algorithms (MD5, SHA-1, DES, RC4) are not used for any security purpose |
| L2 | Keys are stored in a secrets manager or HSM — not in environment variables or config files |
| L2 | Key rotation procedures are documented and tested |
| L3 | Cryptographic agility — the application can switch algorithms without architectural changes |

See also: [Full requirements list](./references/v11-cryptography.md)

---

### V12: Secure Communication

TLS configuration and certificate management.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | TLS 1.2 or higher is enforced for all connections |
| L1 | HSTS is enabled with a minimum max-age of one year |
| L1 | TLS certificates are valid, not expired, and issued by a trusted CA |
| L2 | Only strong cipher suites are enabled (ECDHE + AES-GCM or ChaCha20-Poly1305) |
| L2 | Certificate pinning is implemented for mobile applications |
| L3 | mTLS is used for service-to-service communication |

See also: [Full requirements list](./references/v12-communication.md)

---

### V13: Configuration

Application and infrastructure configuration security.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | Default credentials are changed or removed before deployment |
| L1 | Debug mode is disabled in production |
| L1 | Security headers are set (CSP, HSTS, X-Content-Type-Options) |
| L2 | Configuration is deployed via infrastructure-as-code with version control |
| L2 | Secrets are managed via a dedicated secrets manager |
| L2 | Environments (dev, staging, prod) use distinct configurations |
| L3 | Configuration drift detection is automated |

See also: [Full requirements list](./references/v13-configuration.md)

---

### V14: Data Protection

PII handling, data classification, privacy controls, and data retention.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | Sensitive data is identified and classified |
| L1 | PII is not logged, cached, or stored unnecessarily |
| L1 | Sensitive data in HTTP responses includes appropriate cache-control headers |
| L1 | Server-side data is the authoritative source — client-side data is never trusted |
| L2 | Data retention policies are defined and enforced for all data categories |
| L2 | Data subject access and deletion requests can be fulfilled |
| L2 | Sensitive data is encrypted at rest |
| L3 | Data lineage is tracked — which systems processed which data |
| L3 | Automated data classification scanning is deployed |

See also: [Full requirements list](./references/v14-data-protection.md)

---

### V15: Secure Coding and Architecture

Dependency management, memory safety, and component isolation.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | Third-party dependencies are tracked and updated regularly |
| L1 | Known-vulnerable dependencies are not deployed to production |
| L1 | Application components run with minimum required privileges |
| L2 | SBOM is maintained for all applications |
| L2 | Security architecture review is performed for significant changes |
| L3 | Memory-safe languages are preferred for new security-critical components |
| L3 | Component isolation (containers, sandboxes) limits blast radius |

See also: [Full requirements list](./references/v15-secure-coding.md)

---

### V16: Security Logging and Error Handling

Audit logging, error handling, and log protection.

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | Authentication events (success and failure) are logged |
| L1 | Access control failures are logged |
| L1 | Error messages don't reveal sensitive information to users |
| L2 | Logs are sent to a centralized, append-only log management system |
| L2 | Alerting rules detect suspicious patterns (brute force, privilege escalation) |
| L2 | Logs include sufficient context (who, what, when, where, outcome) |
| L3 | Log integrity is verified (hash chains, tamper-evident storage) |
| L3 | Security events trigger automated response (account lockout, session termination) |

See also: [Full requirements list](./references/v16-logging.md)

---

### V17: WebRTC

Peer-to-peer communication security (new in ASVS 5.0).

**Key Requirements**:

| Level | Requirement |
|-------|------------|
| L1 | All WebRTC connections use DTLS-SRTP encryption |
| L1 | TURN server credentials are short-lived and scoped per session |
| L1 | Signaling channels are authenticated and encrypted |
| L2 | ICE candidate filtering prevents leaking internal IP addresses |
| L2 | Media streams require explicit user consent before activation |
| L3 | End-to-end encryption is implemented for media streams where required |

See also: [Full requirements list](./references/v17-webrtc.md)

---

## Verification Workflow

### Step 1: Scope & Level Selection

Determine which ASVS level is appropriate:
- **L1**: All applications. Minimum viable security. Focus on automated testing and common vulnerabilities.
- **L2**: Applications handling sensitive data (PII, financial, health). The recommended target for most production applications.
- **L3**: Critical applications (financial infrastructure, healthcare, government, safety-critical systems).

### Step 2: Chapter Prioritization

Prioritize chapters based on the application's risk profile:
- **Authentication-heavy apps**: V6, V7, V9, V10 first
- **API-first applications**: V4, V1, V8 first
- **Data-sensitive applications**: V14, V11, V12 first
- **Public-facing web apps**: V1, V3, V6, V7 first

### Step 3: Requirement Review

For each chapter at the target level, review each requirement:
- **Met**: Control is implemented and verified
- **Not Met**: Control is missing or insufficient
- **Not Applicable**: Requirement doesn't apply to this application (document why)

### Step 4: Gap Remediation

For each "Not Met" requirement, define the remediation action, affected component(s), and verification method.

### Step 5: Verification Evidence

Document evidence for each "Met" requirement: test results, code review findings, configuration audits, or tool scan results.

### Step 6: Continuous Verification

Integrate ASVS checks into CI/CD: SAST for coding requirements, DAST for runtime requirements, configuration scanning for infrastructure requirements. Reassess periodically as the application evolves.

---

## Level Selection Guide

| Factor | L1 | L2 | L3 |
|--------|----|----|-----|
| Data sensitivity | Public, low-sensitivity internal | PII, financial, health, confidential | High-value, life-safety, critical infrastructure |
| Regulatory requirements | Minimal | GDPR, HIPAA, PCI DSS | GDPR + additional sector-specific regulation |
| Threat landscape | Opportunistic attackers | Targeted attacks, organized crime | Nation-state, advanced persistent threats |
| Verification method | Automated scanning + basic pentest | Automated + manual security review | Formal verification + red teaming |
| Typical applications | Internal tools, blogs, brochure sites | SaaS, e-commerce, patient portals | Banking, healthcare infrastructure, government |
