---
name: owasp-web-security-risks-2025
description: "Assess and remediate OWASP Top 10:2025 web application security risks. Covers broken access control, security misconfiguration, supply chain failures, cryptographic failures, injection, insecure design, authentication failures, integrity failures, logging gaps, and exception handling — with prevention guidance, CWE mappings, and regulatory context for GDPR, HIPAA, PCI DSS, and SOC 2."
---

# OWASP Top 10:2025 — Web Application Security Risks

Every web application you build or maintain is exposed to these ten risk categories. The OWASP Top 10:2025 is the industry-standard awareness document for web application security, derived from incidence data across hundreds of organizations. Use this skill to review code for Top 10 risks, get prevention guidance for a specific category, or run a structured security assessment.

**Access & Configuration**: How your application enforces authorization, hardens configuration, and manages its supply chain. Risks: A01, A02, A03.

**Data & Input Security**: How your application protects data in transit/at rest and handles untrusted input. Risks: A04, A05.

**Design & Authentication**: How your application is architected for security and verifies identity. Risks: A06, A07.

**Integrity & Observability**: How your application ensures data/software integrity, logs security events, and handles failures safely. Risks: A08, A09, A10.

---

## Information Gathering

**Before producing guidance, ask targeted questions to tailor the output.** General guidance is always acceptable when the user can't answer — but the more context you gather, the more specific and actionable the output.

### Determine the user's goal first

Ask: *"Are you looking for (a) quick guidance on a specific risk category, (b) a security review of your application against the Top 10, or (c) help fixing a specific vulnerability you've identified?"*

---

### If (a) — Targeted risk lookup

Ask these before pulling prevention detail:

1. **Which risk(s)?** — "Which Top 10 category are you focused on, or what problem are you trying to solve?" (Map the answer to A01–A10 if they don't know the IDs.)
2. **Tech stack** — "What framework and language is your application built with?"
3. **Data sensitivity** — "What categories of data does it handle? (PII, PHI, financial records, credentials, public content?)"
4. **Current controls** — "Do you have any mitigations in place already?"

If the user can answer all four, produce targeted prevention guidance for that risk in their specific context. If they can only answer some, give general guidance and call out what would change with more context.

---

### If (b) — Full security review

Work through the assessment workflow below, but gather this first:

1. **Scope** — "Are we reviewing a single application or multiple services? Do you want all 10 categories or a specific subset?"
2. **Architecture** — "Describe your application architecture: monolith, microservices, serverless? Frontend framework? API layer?"
3. **Data flows** — "What data enters and exits the system? Where is it stored, and who has access?"
4. **Regulatory obligations** — "Which compliance frameworks apply? (PCI DSS, HIPAA, GDPR, SOC 2, others?)"
5. **Known gaps** — "Are there risks you already know are weak spots?"

---

### If (c) — Fixing a specific vulnerability

Ask before proposing a fix:

1. **Vulnerability details** — "What's the vulnerability? Do you have a CVE, CWE, or scanner finding?"
2. **Affected code** — "Can you point me to the affected code or describe the component?"
3. **Constraints** — "Are there framework limitations, backward-compatibility requirements, or deployment constraints?"

---

### General guidance fallback

If the user can't or won't answer intake questions, proceed with general guidance and explicitly state: *"These recommendations are based on general best practices — with more context about your stack, data categories, and current controls, I can make this significantly more specific."*

---

## Output Constraints

When producing assessments, reviews, or remediation plans:

- **No time estimates.** Do not specify days, weeks, months, quarters, or years. Use sequential phases without durations.
- **No dollar amounts.** Do not estimate costs, budgets, fines, or penalties.
- **Always cite the risk ID** (A01–A10) and relevant CWE numbers when referencing specific risks.

---

## Quick Reference: OWASP Top 10:2025

| ID | Risk Name | Primary Threat | Domain |
|----|-----------|----------------|--------|
| A01 | Broken Access Control | Unauthorized access to resources, privilege escalation | Access & Configuration |
| A02 | Security Misconfiguration | Default configs, verbose errors, unnecessary features enabled | Access & Configuration |
| A03 | Software Supply Chain Failures | Compromised dependencies, typosquatting, unsigned artifacts | Access & Configuration |
| A04 | Cryptographic Failures | Cleartext data, weak algorithms, poor key management | Data & Input Security |
| A05 | Injection | SQL, NoSQL, OS, LDAP injection via untrusted input | Data & Input Security |
| A06 | Insecure Design | Missing security controls at the architecture/design level | Design & Authentication |
| A07 | Authentication Failures | Broken auth flows, credential stuffing, weak passwords | Design & Authentication |
| A08 | Software or Data Integrity Failures | Unsigned updates, deserialization flaws, CI/CD compromise | Integrity & Observability |
| A09 | Security Logging & Alerting Failures | Missing audit trails, no alerting, log injection | Integrity & Observability |
| A10 | Mishandling of Exceptional Conditions | Failing open, information leakage via errors, unhandled states | Integrity & Observability |

---

## Access & Configuration Risks

### A01:2025 — Broken Access Control

**Threat**: Users act outside their intended permissions. Attackers bypass access checks to view or modify other users' records, escalate privileges, or access admin functionality. Common patterns include IDOR (insecure direct object references), missing function-level access control, CORS misconfiguration, and metadata manipulation (JWT tampering, cookie replay).

**Why it matters**: Access control is the #1 web application risk. On average, 3.73% of applications tested had one or more CWEs in this category. A single access control bypass can expose every record in the system.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Deny by default — access requires an explicit grant; enforce record ownership (users can only CRUD their own records unless explicitly authorized); implement RBAC or ABAC consistently across the application; disable web server directory listing; log and alert on access control failures |
| **Implementation** | Enforce access control in server-side code or server-side API — never rely on client-side checks; use a centralized access control mechanism rather than scattering checks; validate permissions on every request, not just at login; invalidate sessions and tokens on logout; rate-limit API and controller access to minimize automated abuse |
| **Testing** | Test access control with integration tests that assert unauthorized access returns 403/404; include horizontal privilege escalation tests (user A accessing user B's data); verify CORS headers restrict origins to an explicit allow-list |

**Key CWEs**: CWE-200, CWE-201, CWE-352, CWE-639, CWE-862, CWE-863, CWE-913

See also: [Full details & implementation guidance](./references/a01.md)

---

### A02:2025 — Security Misconfiguration

**Threat**: Applications ship with default credentials, unnecessary features enabled, overly verbose error messages, missing security headers, or misconfigured cloud permissions. Includes XML External Entity (XXE) processing, unpatched systems, and permissive CORS/CSP policies.

**Why it matters**: Misconfiguration is the easiest class of vulnerability to exploit and the hardest to eliminate at scale. Cloud and containerized deployments multiply the configuration surface — a single misconfigured S3 bucket, Kubernetes RBAC role, or Terraform default exposes entire environments.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Establish a hardened baseline configuration; use infrastructure-as-code with security defaults; separate development, staging, and production configurations; disable all unnecessary features, ports, services, and accounts |
| **Implementation** | Remove default credentials; disable verbose error messages in production; set security headers (CSP, HSTS, X-Content-Type-Options, Referrer-Policy); configure CORS with explicit origins; disable XML external entity processing; keep all software and dependencies patched |
| **Testing** | Automate configuration audits (CIS benchmarks, cloud security posture management); test for default credentials; scan for missing security headers; verify error handling does not leak stack traces or internal paths |

**Key CWEs**: CWE-2, CWE-11, CWE-13, CWE-15, CWE-16, CWE-388, CWE-611

See also: [Full details & implementation guidance](./references/a02.md)

---

### A03:2025 — Software Supply Chain Failures

**Threat**: Attackers compromise upstream dependencies via typosquatting, dependency confusion, malicious package updates, or hijacked maintainer accounts. Build pipelines pull unverified artifacts. Unsigned packages and unchecked integrity hashes allow silent substitution.

**Why it matters**: This is a new Top 10 category for 2025, reflecting the explosive growth of supply chain attacks (SolarWinds, codecov, event-stream, xz-utils). A single compromised transitive dependency can backdoor thousands of downstream applications.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Maintain a software bill of materials (SBOM) for all applications; use lock files and pin dependency versions; verify package signatures and checksums; evaluate dependency health (maintenance activity, known vulnerabilities, bus factor) before adoption |
| **Implementation** | Use private package registries with upstream mirroring and integrity verification; enable dependency scanning in CI/CD (npm audit, pip-audit, trivy, grype); block known-vulnerable versions from being deployed; require signed commits and artifacts in the build pipeline |
| **Testing** | Audit transitive dependencies periodically; test for dependency confusion by publishing internal package names to public registries; monitor for typosquatting variants of your dependencies; validate SBOM accuracy against actual deployed artifacts |

**Key CWEs**: CWE-426, CWE-427, CWE-506, CWE-829, CWE-1357

See also: [Full details & implementation guidance](./references/a03.md)

---

## Data & Input Security Risks

### A04:2025 — Cryptographic Failures

**Threat**: Sensitive data transmitted or stored in cleartext. Weak or deprecated algorithms (MD5, SHA-1, DES, RC4). Poor key management — hardcoded keys, keys in source control, no rotation. Missing TLS or TLS misconfiguration (weak ciphers, expired certificates, no HSTS).

**Why it matters**: Cryptographic failures directly expose sensitive data — passwords, credit cards, health records, personal data, and business secrets. Regulatory frameworks (GDPR Art. 32, HIPAA §164.312, PCI DSS Req. 3–4) mandate encryption at rest and in transit.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Classify data by sensitivity; identify which data needs encryption at rest and in transit; don't store sensitive data unnecessarily — the best protection is not having the data; use authenticated encryption (AES-256-GCM) for data at rest; enforce TLS 1.2+ for all data in transit with strong cipher suites |
| **Implementation** | Use well-vetted cryptographic libraries — never implement custom crypto; store passwords with bcrypt, scrypt, or Argon2id with appropriate work factors; manage keys in a dedicated secrets manager or HSM — never hardcode; enforce HSTS with includeSubDomains and preload; disable legacy protocols (SSLv3, TLS 1.0/1.1) |
| **Testing** | Scan for hardcoded secrets in source control (truffleHog, gitleaks); test TLS configuration (testssl.sh, ssllabs); verify password hashing algorithms and work factors; audit key rotation schedules; check that sensitive data isn't cached by browsers or CDNs |

**Key CWEs**: CWE-261, CWE-296, CWE-310, CWE-319, CWE-321, CWE-327, CWE-328, CWE-329, CWE-330, CWE-331, CWE-780

See also: [Full details & implementation guidance](./references/a04.md)

---

### A05:2025 — Injection

**Threat**: Untrusted data sent to an interpreter as part of a command or query — SQL, NoSQL, OS command, LDAP, XPath, ORM, Expression Language, or template injection. Includes cross-site scripting (XSS) where user input is rendered in browser context without encoding.

**Why it matters**: Injection has been in the Top 10 since its inception. A successful injection can read, modify, or delete all data in a database, execute arbitrary commands on the server, or hijack user sessions via XSS.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Use parameterized queries or prepared statements for all database access; use an ORM with parameterized query support; separate data from commands at the architecture level; apply input validation as defense-in-depth (allow-list preferred over deny-list) |
| **Implementation** | Use parameterized/prepared statements — never concatenate user input into queries; use context-aware output encoding for XSS prevention (HTML entity, JavaScript, URL, CSS encoding); use LIMIT and other SQL controls to prevent mass disclosure; validate, filter, and sanitize all user-supplied input server-side |
| **Testing** | Use SAST tools to detect injection flaws in source code; use DAST tools to test running applications for injection; include injection payloads in integration tests; test for blind injection variants (time-based, boolean-based, out-of-band) |

**Key CWEs**: CWE-20, CWE-74, CWE-75, CWE-77, CWE-78, CWE-79, CWE-80, CWE-89, CWE-90, CWE-94, CWE-917

See also: [Full details & implementation guidance](./references/a05.md)

---

## Design & Authentication Risks

### A06:2025 — Insecure Design

**Threat**: Missing or ineffective security controls at the design level — not implementation bugs, but architectural flaws. Includes missing threat modeling, insecure business logic, lack of rate limiting on sensitive operations, and missing segregation between tenants.

**Why it matters**: You cannot fix insecure design with a perfect implementation. If the architecture doesn't account for abuse scenarios, no amount of input validation will prevent business logic attacks. Insecure design is a root cause that produces entire classes of vulnerabilities.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Integrate threat modeling into the design phase (STRIDE, PASTA, or lightweight threat assessment); establish and use a library of secure design patterns (tenant isolation, rate limiting, circuit breakers); write abuse cases and misuse stories alongside user stories; define security requirements for every feature before implementation |
| **Implementation** | Implement rate limiting on authentication, password reset, and other sensitive operations; enforce tenant isolation at every layer (database, cache, file storage, queues); use feature flags and kill-switches for risky features; plausibility-check business transactions (price, quantity, frequency) server-side |
| **Testing** | Conduct design reviews with security-focused participants; test abuse cases explicitly; validate tenant isolation with cross-tenant access tests; test rate limits and business logic constraints under load |

**Key CWEs**: CWE-73, CWE-183, CWE-209, CWE-256, CWE-284, CWE-501, CWE-522, CWE-602, CWE-653

See also: [Full details & implementation guidance](./references/a06.md)

---

### A07:2025 — Authentication Failures

**Threat**: Applications permit credential stuffing, brute force, or default passwords. Weak or missing multi-factor authentication. Session tokens that don't rotate after login, appear in URLs, or lack proper expiration. Password recovery flows that leak information.

**Why it matters**: Authentication is the gateway to everything. Broken authentication directly enables account takeover, identity theft, and unauthorized access to all data the compromised account can reach.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Require multi-factor authentication for all sensitive operations; enforce strong password policies (length > complexity, NIST SP 800-63B); design login flows to be timing-safe (don't reveal whether username or password was wrong); implement account lockout or progressive delays after failed attempts |
| **Implementation** | Use a well-tested authentication framework — don't build custom auth; hash passwords with Argon2id, bcrypt, or scrypt; rotate session IDs after successful login; set session cookies with Secure, HttpOnly, SameSite=Strict; invalidate sessions server-side on logout; never expose session tokens in URLs |
| **Testing** | Test for credential stuffing resistance; verify MFA enforcement; test session fixation and session rotation; verify account lockout behavior; test password recovery flow for information leakage; check that default credentials are removed |

**Key CWEs**: CWE-255, CWE-259, CWE-287, CWE-288, CWE-290, CWE-294, CWE-295, CWE-297, CWE-300, CWE-302, CWE-304, CWE-306, CWE-307

See also: [Full details & implementation guidance](./references/a07.md)

---

## Integrity & Observability Risks

### A08:2025 — Software or Data Integrity Failures

**Threat**: Applications rely on plugins, libraries, or modules from untrusted sources without integrity verification. Insecure CI/CD pipelines allow unauthorized code or configuration changes. Insecure deserialization allows remote code execution or object manipulation.

**Why it matters**: An attacker who compromises your update mechanism or CI/CD pipeline can push malicious code to every user of your application. Deserialization of untrusted data remains one of the most severe vulnerability classes.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Use digital signatures to verify software and data integrity; ensure CI/CD pipelines have proper access control, segregation, and audit logging; don't deserialize untrusted data — use safe serialization formats (JSON) instead of native object serialization; implement code review and approval gates for all production changes |
| **Implementation** | Verify checksums and digital signatures for all dependencies and updates; use signed commits and protected branches; configure CI/CD with least-privilege service accounts; if deserialization is required, enforce strict type constraints and integrity checks; implement Content Security Policy to prevent inline script execution |
| **Testing** | Audit CI/CD pipeline permissions and access logs; test for deserialization vulnerabilities; verify that unsigned or tampered updates are rejected; test code review bypass scenarios; validate that rollback mechanisms work |

**Key CWEs**: CWE-345, CWE-353, CWE-426, CWE-494, CWE-502, CWE-565, CWE-784, CWE-829, CWE-830, CWE-915

See also: [Full details & implementation guidance](./references/a08.md)

---

### A09:2025 — Security Logging & Alerting Failures

**Threat**: Login, access control, and input validation failures are not logged. Logs are only stored locally. Alerting thresholds and response escalation are absent or ineffective. Logs are visible to users or attackers. Penetration testing and DAST scans don't trigger alerts.

**Why it matters**: Without logging and alerting, breaches go undetected. The median time to detect a breach is still measured in months. If your application doesn't log security-relevant events and alert on anomalies, attackers operate with impunity.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Define which events are security-relevant and must be logged (authentication, access control, input validation, privileged operations); ensure logs capture sufficient context (who, what, when, where, outcome) without logging sensitive data (passwords, tokens, PII); design log aggregation and alerting from the start |
| **Implementation** | Log all authentication events (success and failure); log access control failures; log input validation failures; use a structured log format (JSON) for machine parsing; send logs to a centralized, append-only log management system; implement alerting rules for suspicious patterns (brute force, privilege escalation, anomalous access) |
| **Testing** | Verify that security events produce log entries; test that alerts fire for known attack patterns; confirm logs don't contain sensitive data; test log injection resistance (CRLF, format string); verify log integrity and retention policies |

**Key CWEs**: CWE-117, CWE-223, CWE-532, CWE-778

See also: [Full details & implementation guidance](./references/a09.md)

---

### A10:2025 — Mishandling of Exceptional Conditions

**Threat**: Applications fail open instead of fail-safe. Error messages reveal stack traces, database queries, or internal paths. Unhandled exceptions leave the application in an insecure state. Resource exhaustion conditions (OOM, disk full, connection pool exhaustion) are not gracefully handled.

**Why it matters**: This is a new Top 10 category for 2025, containing 24 CWEs focused on improper error handling, logical errors, and failing open. When applications don't handle exceptions safely, attackers gain information about the system's internals and can force the application into states where security controls are bypassed.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Design for fail-safe defaults — denied access, closed connections, rejected transactions; define error handling strategy at the architecture level (global exception handlers, circuit breakers, graceful degradation); ensure security controls remain active during error states |
| **Implementation** | Use global exception handlers that return generic error messages to users; log detailed error information server-side only; handle all checked and unchecked exceptions explicitly; implement circuit breakers for external dependencies; set resource limits (timeouts, connection pools, memory) and handle exhaustion gracefully; never expose stack traces, query strings, or internal paths in production error responses |
| **Testing** | Test error handling with invalid inputs, resource exhaustion, and dependency failures; verify error responses don't leak internal information; test that security controls remain active during error states; inject faults to verify graceful degradation; test circuit breaker behavior |

**Key CWEs**: CWE-230, CWE-248, CWE-280, CWE-354, CWE-391, CWE-392, CWE-393, CWE-394, CWE-395, CWE-396, CWE-397, CWE-460, CWE-544, CWE-636, CWE-703, CWE-754, CWE-755

See also: [Full details & implementation guidance](./references/a10.md)

---

## Assessment Workflow

When conducting a full security review against the Top 10:2025, follow these steps:

### Step 1: Scope & Inventory

Identify all applications, services, and APIs in scope. For each, document: technology stack, data sensitivity classification, deployment model, and regulatory obligations.

### Step 2: Risk-by-Risk Evaluation

For each of the 10 risk categories, assess:
- **Exposure**: Does the application have attack surface for this risk?
- **Controls**: What prevention measures are in place?
- **Gaps**: Where do current controls fall short of the prevention guidance?
- **Evidence**: What testing or audit evidence supports the assessment?

### Step 3: Gap Analysis

Compile gaps into a prioritized list. Prioritize by: data sensitivity × exploitability × current control maturity.

### Step 4: Remediation Roadmap

For each gap, specify: the risk category, the specific prevention measure to implement, the affected component(s), and dependencies or blockers.

### Step 5: Validation

After remediation, re-test each addressed gap. Use automated scanning (SAST, DAST, SCA) plus manual verification for logic-dependent risks (A01, A06, A07).

### Step 6: Continuous Monitoring

Establish ongoing controls: dependency scanning in CI/CD, security header monitoring, log-based alerting, and periodic reassessment against the Top 10.

---

## Regulatory Mapping

| Risk | GDPR | HIPAA | PCI DSS 4.0 | SOC 2 |
|------|------|-------|-------------|-------|
| A01 | Art. 5(1)(f), Art. 32 | §164.312(a)(1) | Req. 7, 8 | CC6.1–CC6.3 |
| A02 | Art. 32 | §164.312(a)(2)(iv) | Req. 2, 6 | CC6.1, CC7.1 |
| A03 | Art. 28, Art. 32 | §164.308(b)(1) | Req. 6.3, 12.8 | CC9.2 |
| A04 | Art. 32(1)(a) | §164.312(a)(2)(iv), §164.312(e)(1) | Req. 3, 4 | CC6.1, CC6.7 |
| A05 | Art. 5(1)(f), Art. 32 | §164.312(a)(1) | Req. 6.2 | CC6.1 |
| A06 | Art. 25 (data protection by design) | §164.308(a)(1)(ii)(A) | Req. 6.2 | CC3.1, CC3.2 |
| A07 | Art. 32 | §164.312(d) | Req. 8 | CC6.1, CC6.2 |
| A08 | Art. 32 | §164.312(c)(1) | Req. 6.2, 11 | CC7.1, CC8.1 |
| A09 | Art. 33 (breach notification) | §164.312(b) | Req. 10 | CC7.2, CC7.3 |
| A10 | Art. 32 | §164.312(a)(2)(iv) | Req. 6.2 | CC7.1 |
