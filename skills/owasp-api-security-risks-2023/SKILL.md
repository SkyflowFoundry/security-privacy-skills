---
name: owasp-api-security-risks-2023
description: "Assess and remediate OWASP API Security Top 10:2023 risks. Covers broken object-level and function-level authorization (BOLA/BFLA), authentication, resource consumption, SSRF, inventory management, and unsafe API consumption — with prevention guidance, example attack scenarios, and regulatory mapping for GDPR, HIPAA, PCI DSS, and SOC 2."
---

# OWASP API Security Top 10:2023

APIs are the backbone of modern applications and the primary attack surface for data breaches. The OWASP API Security Top 10:2023 identifies the ten most critical security risks specific to APIs — REST, GraphQL, gRPC, and WebSocket. Use this skill to review API designs and implementations, get prevention guidance for a specific risk, or run a structured API security assessment.

**Authorization Risks**: How your API enforces who can access what data and which operations. Risks: API1, API3, API5.

**Authentication & Access**: How your API verifies identity and controls resource consumption. Risks: API2, API4.

**Business Logic & Server-Side**: How your API protects against abuse of legitimate flows and server-side attacks. Risks: API6, API7.

**Operations & Integration**: How your API is configured, inventoried, and how it consumes external APIs. Risks: API8, API9, API10.

---

## Information Gathering

**Before producing guidance, ask targeted questions to tailor the output.**

### Determine the user's goal first

Ask: *"Are you looking for (a) quick guidance on a specific API security risk, (b) a security review of your API against the Top 10, or (c) help fixing a specific API vulnerability?"*

---

### If (a) — Targeted risk lookup

1. **Which risk(s)?** — "Which API risk are you focused on, or describe the problem." (Map to API1–API10.)
2. **API type** — "What kind of API? REST, GraphQL, gRPC, WebSocket, or mixed?"
3. **Auth model** — "How does your API authenticate and authorize? (API keys, OAuth 2.0, JWT, session cookies, mTLS?)"
4. **Data sensitivity** — "What data does the API expose or accept? (PII, financial, health, internal-only, public?)"

---

### If (b) — Full API security review

1. **Scope** — "How many APIs are we reviewing? Internal, external, or both?"
2. **Architecture** — "Describe your API architecture: monolith, microservices, API gateway, BFF? Do you use an API specification (OpenAPI, GraphQL schema)?"
3. **Auth model** — "Describe your authentication and authorization model."
4. **Regulatory obligations** — "Which compliance frameworks apply? (PCI DSS, HIPAA, GDPR, SOC 2?)"
5. **Known gaps** — "Any risks you already know are weak spots?"

---

### If (c) — Fixing a specific vulnerability

1. **Vulnerability details** — "What's the issue? Do you have a scanner finding, CVE, or bug report?"
2. **Affected endpoint** — "Which endpoint(s) are affected? Can you share the API spec or route definition?"
3. **Constraints** — "Are there backward-compatibility, versioning, or client-migration constraints?"

---

### General guidance fallback

If the user can't answer intake questions, proceed with general guidance and note: *"These recommendations are based on general best practices — with more context about your API type, auth model, and data categories, I can make this significantly more specific."*

---

## Output Constraints

- **No time estimates.** Use sequential phases without durations.
- **No dollar amounts.** Focus on risks and controls, not costs.
- **Always cite the risk ID** (API1–API10) when referencing specific risks.

---

## Quick Reference: API Security Top 10:2023

| ID | Risk Name | Primary Threat | Domain |
|----|-----------|----------------|--------|
| API1 | Broken Object Level Authorization | Accessing other users' objects by manipulating IDs | Authorization |
| API2 | Broken Authentication | Exploiting weak auth mechanisms to assume identities | Authentication & Access |
| API3 | Broken Object Property Level Authorization | Reading/writing object properties the user shouldn't access | Authorization |
| API4 | Unrestricted Resource Consumption | Exhausting API resources via unthrottled requests | Authentication & Access |
| API5 | Broken Function Level Authorization | Accessing admin or privileged functions as a regular user | Authorization |
| API6 | Unrestricted Access to Sensitive Business Flows | Automating business flows in unintended ways | Business Logic |
| API7 | Server-Side Request Forgery (SSRF) | Tricking the server into making requests to internal resources | Server-Side |
| API8 | Security Misconfiguration | Default configs, verbose errors, permissive CORS | Operations |
| API9 | Improper Inventory Management | Untracked API versions, undocumented endpoints | Operations |
| API10 | Unsafe Consumption of APIs | Trusting third-party API responses without validation | Integration |

---

## Authorization Risks

### API1:2023 — Broken Object Level Authorization (BOLA)

**Threat**: Attackers replace object IDs in API requests to access resources belonging to other users. The API processes the request without verifying the authenticated user is authorized to access the specific object. BOLA is the single most common and impactful API vulnerability.

**Why it matters**: A single BOLA vulnerability can expose every record in the system. Automated exploitation is trivial — attackers script sequential or randomized ID enumeration to exfiltrate entire datasets.

**Example Attack**:
```
# Legitimate request
GET /api/v1/users/1001/medical-records
Authorization: Bearer <user_1001_token>

# BOLA attack — same token, different user's data
GET /api/v1/users/1002/medical-records
Authorization: Bearer <user_1001_token>
# Returns user 1002's records if no ownership check
```

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Define an authorization model that maps users to object ownership; use random, unpredictable IDs (UUIDs) instead of sequential integers to make enumeration harder (but don't rely on this as a security control); enforce authorization checks at the data layer, not just the controller |
| **Implementation** | Check object ownership on every data access operation — not just read, but update and delete too; implement a centralized authorization function called from every endpoint; for database queries, always include the user/tenant ID in the WHERE clause; return 404 (not 403) for unauthorized objects to avoid confirming their existence |
| **Testing** | Test every endpoint with another user's valid object IDs; automate BOLA testing in CI/CD; test with both sequential and UUID-based IDs; verify that bulk/list endpoints filter by the authenticated user's permissions |

**Key CWEs**: CWE-284, CWE-285, CWE-639

See also: [Full details & implementation guidance](./references/api01.md)

---

### API3:2023 — Broken Object Property Level Authorization

**Threat**: APIs expose object properties that users shouldn't see (excessive data exposure) or accept writes to properties users shouldn't modify (mass assignment). This is the combination of the former API3:2019 (Excessive Data Exposure) and API6:2019 (Mass Assignment).

**Why it matters**: APIs often return entire database objects serialized to JSON, including internal fields (role, balance, isAdmin, internal notes). On the write side, attackers add unexpected properties to requests to escalate privileges or modify protected fields.

**Example Attack**:
```
# Excessive data exposure — API returns too many fields
GET /api/users/me
Response: { "name": "Alice", "email": "...", "ssn": "123-45-6789",
            "role": "user", "internal_notes": "VIP customer" }

# Mass assignment — attacker adds unexpected field
PUT /api/users/me
Body: { "name": "Alice", "role": "admin" }  # Escalates to admin
```

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Define explicit response schemas per endpoint — never return raw database objects; define explicit allow-lists for writable properties per role; use separate DTOs/view models for read and write operations |
| **Implementation** | Serialize responses through explicit schema mappings (not ORM model.toJSON()); validate request bodies against a strict schema that only accepts expected properties; reject requests with unexpected properties (don't silently ignore them); for GraphQL, use field-level authorization resolvers |
| **Testing** | Compare API responses against the documented schema — flag any undocumented fields; test mass assignment by sending requests with unexpected properties (role, isAdmin, balance, price); verify that different user roles receive appropriately filtered responses |

**Key CWEs**: CWE-213, CWE-915

See also: [Full details & implementation guidance](./references/api03.md)

---

### API5:2023 — Broken Function Level Authorization (BFLA)

**Threat**: Regular users access administrative functions by changing the HTTP method, URL path, or request parameters. APIs fail to enforce role-based access on specific operations — a user who can GET a resource may also be able to DELETE it.

**Why it matters**: BFLA gives unprivileged users access to administrative operations: user management, configuration changes, data exports, and system controls. Unlike BOLA (accessing data), BFLA enables privileged actions.

**Example Attack**:
```
# Regular user accessing admin endpoint
DELETE /api/admin/users/1002
Authorization: Bearer <regular_user_token>

# Method-based BFLA — user can GET but also PUT/DELETE
GET /api/users/1002      # Allowed
DELETE /api/users/1002   # Should be denied but isn't
```

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Define a clear role/permission matrix mapping roles to allowed operations on each resource; separate admin and user API paths (or enforce role checks consistently); default-deny: every endpoint requires an explicit permission grant |
| **Implementation** | Enforce role-based authorization on every endpoint and HTTP method combination; use middleware or decorators that check permissions before the handler executes; don't rely on client-side UI to hide admin functionality — the API must enforce it; test that changing HTTP methods (GET to DELETE, POST to PUT) is properly authorized |
| **Testing** | Test every admin endpoint with non-admin tokens; test every endpoint with all HTTP methods (GET, POST, PUT, PATCH, DELETE); verify that role checks apply at the API layer, not just the UI; automate BFLA testing by replaying admin requests with user credentials |

**Key CWEs**: CWE-285

See also: [Full details & implementation guidance](./references/api05.md)

---

## Authentication & Access Risks

### API2:2023 — Broken Authentication

**Threat**: Weak authentication mechanisms allow attackers to assume other users' identities. Includes missing authentication on sensitive endpoints, weak token generation, improper token validation, and API keys used as sole authentication.

**Why it matters**: Authentication is the gatekeeper for API access. Broken authentication gives attackers full access to victim accounts and all associated data.

**Example Attack**:
```
# Missing authentication on sensitive endpoint
GET /api/internal/user-exports
# No Authorization header required — returns all user data

# Weak JWT validation
# Header: {"alg": "none"}  — algorithm confusion attack
# Server accepts unsigned token
```

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Identify all authentication flows and ensure none are bypassed; don't use API keys as sole authentication for user-facing APIs (API keys identify the calling application, not the user); use standard, proven authentication protocols (OAuth 2.0, OpenID Connect); implement anti-brute-force mechanisms |
| **Implementation** | Validate JWT signatures strictly — reject `alg: none`, validate `iss`, `aud`, `exp`; use short-lived access tokens with refresh token rotation; enforce rate limiting on authentication endpoints; don't expose credentials in URLs or logs; invalidate tokens server-side on logout and password change |
| **Testing** | Test endpoints without authentication headers; test JWT with `alg: none` and modified claims; test refresh token reuse after rotation; verify rate limiting on login/token endpoints; test API key authorization boundaries |

**Key CWEs**: CWE-204, CWE-307, CWE-798

See also: [Full details & implementation guidance](./references/api02.md)

---

### API4:2023 — Unrestricted Resource Consumption

**Threat**: APIs without rate limiting, pagination limits, or payload size restrictions allow attackers to exhaust server resources (CPU, memory, bandwidth, storage) or cause disproportionate costs in pay-per-use environments.

**Why it matters**: Resource exhaustion causes denial of service. In cloud environments, it also causes financial damage — an unthrottled API can trigger unbounded compute, storage, or egress charges.

**Example Attack**:
```
# Missing rate limiting — credential stuffing
for password in wordlist:
    POST /api/auth/login {"email": "victim@co.com", "password": password}
    # No rate limit → millions of attempts

# Missing pagination — entire dataset exfiltration
GET /api/users?page_size=999999999
# Returns all records in one response

# Resource-intensive operation
POST /api/reports/generate {"date_range": "2000-01-01..2025-12-31"}
# Generates massive report consuming server resources
```

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Define rate limits per endpoint based on business requirements; set maximum page sizes for paginated endpoints; implement request size limits (body, file uploads, query complexity); establish cost controls for cloud resources triggered by API calls |
| **Implementation** | Implement rate limiting at the API gateway level (per IP, per user, per API key); enforce pagination with server-side maximum page sizes; set request body size limits; for GraphQL, implement query depth and complexity limits; set timeouts for long-running operations; implement circuit breakers for downstream dependencies |
| **Testing** | Test endpoints without rate limits by sending rapid requests; test with maximum and beyond-maximum page sizes; test with oversized request bodies and file uploads; verify GraphQL query depth/complexity limits; test timeout behavior on slow operations |

**Key CWEs**: CWE-770, CWE-799, CWE-400

See also: [Full details & implementation guidance](./references/api04.md)

---

## Business Logic & Server-Side Risks

### API6:2023 — Unrestricted Access to Sensitive Business Flows

**Threat**: Attackers automate legitimate business flows in ways that harm the business: scalping limited-inventory items, automating referral rewards, mass-creating accounts for spam, or abusing promotional offers.

**Why it matters**: This is business logic abuse, not a technical vulnerability. The API works exactly as designed — the problem is that the design doesn't account for automated, high-volume abuse.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Identify business flows that could be harmful if automated (purchasing, account creation, referrals, voting, reviews); implement business-specific rate limiting (purchases per user per day, referrals per account); design flows that require human interaction where automation would be harmful |
| **Implementation** | Implement CAPTCHA or proof-of-work on abuse-prone endpoints; use device fingerprinting to identify automation; set business logic limits (max purchases, min time between actions, frequency caps); monitor for patterns indicating automation (consistent timing, lack of normal browsing behavior) |
| **Testing** | Test business flows with automated scripts; verify rate limits and business logic constraints; test CAPTCHA bypass resistance; verify that business logic limits are enforced server-side, not just in the UI |

**Key CWEs**: CWE-799, CWE-770

See also: [Full details & implementation guidance](./references/api06.md)

---

### API7:2023 — Server-Side Request Forgery (SSRF)

**Threat**: APIs that fetch remote resources based on user-supplied URLs can be tricked into making requests to internal services, cloud metadata endpoints, or other backend systems the attacker can't reach directly.

**Why it matters**: SSRF turns the API server into a proxy for attacking internal infrastructure. Attackers can read cloud metadata credentials (AWS IMDSv1 at 169.254.169.254), scan internal networks, or access internal services.

**Example Attack**:
```
# User-supplied URL used to fetch data
POST /api/webhooks {"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}
# Server fetches AWS credentials and returns them

POST /api/import {"source": "http://internal-admin:8080/api/users"}
# Server fetches internal admin API data
```

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Avoid accepting user-supplied URLs where possible; if URLs are needed, use an allow-list of permitted domains and protocols; isolate URL-fetching functionality in a network segment with no access to internal services or metadata endpoints |
| **Implementation** | Validate and sanitize all user-supplied URLs; enforce an allow-list of permitted protocols (https only), domains, and ports; block requests to private IP ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 127.0.0.0/8); enforce IMDSv2 (requires token-based access) on AWS; disable URL redirects or validate redirect targets; implement DNS resolution checks before making the request to prevent DNS rebinding |
| **Testing** | Test with internal IPs (127.0.0.1, 169.254.169.254, 10.x.x.x); test with URL redirects to internal services; test DNS rebinding; verify the allow-list is enforced; test non-HTTP protocols (file://, gopher://, dict://) |

**Key CWEs**: CWE-918

See also: [Full details & implementation guidance](./references/api07.md)

---

## Operations & Integration Risks

### API8:2023 — Security Misconfiguration

**Threat**: API-specific misconfiguration: missing security headers, permissive CORS, verbose error messages exposing internals, unnecessary HTTP methods enabled, missing TLS, or default API gateway configurations.

**Why it matters**: Misconfigured APIs expose more information and attack surface than necessary. Combined with other vulnerabilities, misconfiguration amplifies the impact.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Define and enforce a hardened API configuration baseline; automate configuration deployment; use API gateways with security defaults |
| **Implementation** | Configure CORS with explicit origin allow-lists (never `*` for credentialed requests); disable unnecessary HTTP methods; enforce TLS on all endpoints; set appropriate security headers; disable verbose error messages; configure rate limiting at the gateway; use API schema validation (OpenAPI) to reject unexpected fields |
| **Testing** | Scan for missing security headers; test CORS configuration; verify TLS settings; test with unexpected HTTP methods; verify error responses don't leak internals; audit API gateway configuration |

**Key CWEs**: CWE-2, CWE-16, CWE-209, CWE-319, CWE-942

See also: [Full details & implementation guidance](./references/api08.md)

---

### API9:2023 — Improper Inventory Management

**Threat**: Organizations lose track of exposed API endpoints — old versions still running, debug endpoints left in production, undocumented internal APIs accessible externally, deprecated endpoints with weaker security.

**Why it matters**: You can't secure what you don't know exists. Shadow APIs, forgotten beta endpoints, and unretired old versions are among the most common entry points for breaches.

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Maintain a complete API inventory (host, path, version, owner, data classification, exposure level); define API lifecycle policies (deprecation timeline, sunset dates); use API gateways as a single entry point to ensure all traffic is visible |
| **Implementation** | Generate API documentation from code (OpenAPI/Swagger); block access to undocumented endpoints at the gateway; retire deprecated versions on schedule; integrate API discovery into CI/CD (new endpoints require documentation and security review before deployment); tag all API endpoints with owner and data classification |
| **Testing** | Compare live API traffic against the documented inventory — flag undocumented endpoints; scan for old API versions still accessible; test that deprecated endpoints return proper errors; verify API documentation matches implementation |

**Key CWEs**: CWE-1059

See also: [Full details & implementation guidance](./references/api09.md)

---

### API10:2023 — Unsafe Consumption of APIs

**Threat**: Applications that consume third-party APIs trust the responses without validation — accepting data that could contain injection payloads, following redirects blindly, or processing unlimited result sets. Developers often trust third-party APIs more than user input, applying weaker input validation.

**Why it matters**: A compromised or malicious third-party API becomes a trusted injection vector. Unlike direct user input, third-party API responses bypass input validation because developers treat them as "already validated."

**Example Attack**:
```
# Third-party API returns data used in SQL query
third_party_data = fetch("https://api.partner.com/lookup?id=123")
# Attacker compromises partner API to return: {"name": "'; DROP TABLE users; --"}
query = f"INSERT INTO records (name) VALUES ('{third_party_data['name']}')"
# SQL injection via trusted third-party
```

| Layer | Prevention Guidance |
|-------|-------------------|
| **Design** | Treat third-party API responses with the same suspicion as user input; define expected response schemas and validate against them; establish timeouts, rate limits, and circuit breakers for all external API calls; evaluate third-party API security posture before integration |
| **Implementation** | Validate and sanitize all data received from third-party APIs; use parameterized queries even when inserting third-party data; enforce HTTPS for all external API communication; don't blindly follow redirects from external APIs; set response size limits; implement circuit breakers for external dependencies |
| **Testing** | Test with malicious payloads in mock third-party responses; verify input validation applies to third-party data; test behavior when third-party API returns unexpected schemas; test timeout and circuit breaker behavior; verify TLS certificate validation for external APIs |

**Key CWEs**: CWE-20, CWE-295, CWE-829

See also: [Full details & implementation guidance](./references/api10.md)

---

## Assessment Workflow

### Step 1: API Inventory

Catalog all APIs in scope: endpoint URLs, HTTP methods, authentication mechanisms, data classifications, API versions, owners, and exposure level (internal/partner/public).

### Step 2: Risk-by-Risk Evaluation

For each of the 10 risk categories, assess:
- **Exposure**: Does this API have attack surface for this risk?
- **Controls**: What prevention measures are in place?
- **Gaps**: Where do current controls fall short?
- **Evidence**: What testing or audit evidence supports the assessment?

### Step 3: Prioritized Gap Analysis

Prioritize by: data sensitivity × exploitability × blast radius. Authorization risks (API1, API3, API5) typically warrant highest priority due to direct data exposure.

### Step 4: Remediation Roadmap

For each gap: the risk category, specific prevention measure, affected endpoint(s), and dependencies.

### Step 5: Validation

Re-test addressed gaps. Automate recurring tests in CI/CD (BOLA/BFLA testing, schema validation, rate limit verification).

### Step 6: Continuous Monitoring

API traffic monitoring for anomalies, automated schema drift detection, rate limit enforcement at the gateway, and periodic reassessment.

---

## Regulatory Mapping

| Risk | GDPR | HIPAA | PCI DSS 4.0 | SOC 2 |
|------|------|-------|-------------|-------|
| API1 | Art. 5(1)(f), Art. 32 | §164.312(a)(1) | Req. 7 | CC6.1 |
| API2 | Art. 32 | §164.312(d) | Req. 8 | CC6.1, CC6.2 |
| API3 | Art. 5(1)(c) (data minimization) | §164.502(b) (minimum necessary) | Req. 7 | CC6.1 |
| API4 | Art. 32 (availability) | §164.308(a)(7) | Req. 6.2 | CC6.1, CC7.1 |
| API5 | Art. 5(1)(f), Art. 32 | §164.312(a)(1) | Req. 7, 8 | CC6.1, CC6.3 |
| API6 | Art. 25 (data protection by design) | §164.308(a)(1) | Req. 6.2 | CC3.1 |
| API7 | Art. 32 | §164.312(e)(1) | Req. 6.2 | CC6.6 |
| API8 | Art. 32 | §164.312(a)(2)(iv) | Req. 2, 6 | CC6.1, CC7.1 |
| API9 | Art. 30 (records of processing) | §164.308(a)(1) | Req. 6.3, 12.4 | CC3.2 |
| API10 | Art. 28 (processor obligations) | §164.308(b)(1) | Req. 12.8 | CC9.2 |
