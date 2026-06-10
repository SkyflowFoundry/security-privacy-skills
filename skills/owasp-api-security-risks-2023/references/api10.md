# API10:2023 — Unsafe Consumption of APIs

### Attack Mechanics

**Injection via Third-Party Data**
Data received from third-party APIs is used in SQL queries, HTML rendering, or OS commands without sanitization. Developers trust third-party responses more than user input.

**Blind Redirect Following**
APIs that follow redirects from third-party URLs can be redirected to internal services (SSRF via redirect chaining).

**Unbounded Response Processing**
Accepting arbitrarily large responses from third-party APIs leads to memory exhaustion or excessive processing.

**Compromised Upstream**
A previously trusted third-party API is compromised and begins returning malicious payloads. Without validation, these payloads are processed as trusted data.

### Prevention: Detailed Implementation

#### Third-Party Data Validation
```python
# WRONG: Trusting third-party response
partner_data = requests.get("https://api.partner.com/lookup").json()
db.execute(f"INSERT INTO cache (name) VALUES ('{partner_data['name']}')")

# CORRECT: Validate and parameterize
partner_data = requests.get("https://api.partner.com/lookup").json()
validated = PartnerResponseSchema.parse(partner_data)  # Schema validation
db.execute("INSERT INTO cache (name) VALUES (%s)", (validated.name,))  # Parameterized
```

#### Integration Resilience
- Set timeouts for all external API calls.
- Implement circuit breakers (fail fast when upstream is unhealthy).
- Set response size limits.
- Don't follow redirects automatically (or validate redirect targets).
- Verify TLS certificates on external connections.

#### Third-Party API Security Assessment
Before integrating a third-party API, evaluate:
- Does the provider have a security program? (SOC 2, ISO 27001)
- What data will be exchanged? Does the provider's DPA cover it?
- What happens if the provider is compromised?
- Are there contractual guarantees about data handling?

### Testing Checklist

- [ ] Test with malicious payloads in mock third-party responses (SQL injection, XSS, command injection)
- [ ] Verify third-party data is validated against an expected schema
- [ ] Test behavior with oversized responses from third-party APIs
- [ ] Test redirect following behavior
- [ ] Verify TLS certificate validation on external connections
- [ ] Test timeout and circuit breaker behavior when third-party is unavailable
- [ ] Confirm third-party API integrations are documented with data flow diagrams
