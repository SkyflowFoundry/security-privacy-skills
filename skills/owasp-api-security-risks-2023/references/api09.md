# API9:2023 — Improper Inventory Management

### Attack Mechanics

**Shadow APIs**
Undocumented endpoints deployed to production — debug endpoints, beta features, internal tools — that lack proper authentication and authorization.

**Deprecated Versions**
Old API versions (`/v1/`, `/v2/`) still running in production with weaker security controls, known vulnerabilities, or missing patches.

**Environment Exposure**
Development, staging, or testing API environments accessible from the internet, often with relaxed security and test data that mirrors production.

### Prevention: Detailed Implementation

#### API Inventory Management
Maintain a registry of all API endpoints with:
- Host, path, and supported HTTP methods
- API version and lifecycle stage (active, deprecated, sunset)
- Authentication and authorization requirements
- Data classification (what data is exposed)
- Owner team and contact
- Exposure level (internal, partner, public)

#### API Lifecycle Management
- Set deprecation dates when launching new versions.
- Return `Sunset` and `Deprecation` headers on deprecated endpoints.
- Block deprecated endpoints at the gateway after the sunset date.
- Monitor traffic to deprecated endpoints — if still receiving requests, notify consuming teams.

#### API Discovery & Monitoring
- Compare live API traffic against the documented inventory.
- Use API discovery tools to find undocumented endpoints.
- Monitor for new endpoints appearing in production without documentation or security review.
- Ensure staging/test environments are not accessible from the internet.

### Testing Checklist

- [ ] Compare live traffic against API inventory — flag undocumented endpoints
- [ ] Test access to old API versions (/v1/, /v2/) — verify they're properly secured or retired
- [ ] Scan for development/staging environments accessible from the internet
- [ ] Verify deprecated endpoints return proper sunset headers
- [ ] Check that all documented endpoints have assigned owners
- [ ] Test for debug endpoints (/debug, /health, /metrics, /actuator) accessible externally
