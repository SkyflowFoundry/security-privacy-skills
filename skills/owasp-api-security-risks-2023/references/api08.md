# API8:2023 — Security Misconfiguration

### API-Specific Misconfiguration Patterns

**Permissive CORS**
`Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true` allows any website to make authenticated API requests on behalf of the user.

**Verbose Error Responses**
API error responses that include stack traces, SQL queries, file paths, or framework version numbers.

**Unnecessary HTTP Methods**
PUT, DELETE, PATCH, TRACE, or OPTIONS enabled on endpoints that only need GET/POST.

**Missing TLS**
API endpoints accessible over HTTP, or TLS configured with weak ciphers.

**Default API Gateway Config**
API gateways deployed with default settings — no rate limiting, no schema validation, permissive CORS, verbose logging.

### Prevention: Detailed Implementation

#### CORS Configuration
```
# CORRECT: Explicit origin allow-list
Access-Control-Allow-Origin: https://app.example.com
Access-Control-Allow-Methods: GET, POST
Access-Control-Allow-Headers: Authorization, Content-Type
Access-Control-Max-Age: 86400

# WRONG: Wildcard with credentials
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true

# WRONG: Reflecting Origin header without validation
Access-Control-Allow-Origin: [reflected from request]
```

#### API Gateway Hardening
- Enable request schema validation (reject unexpected fields/types).
- Configure rate limiting per client, per endpoint.
- Set request body size limits.
- Enable access logging.
- Configure TLS termination with strong cipher suites.
- Disable unnecessary HTTP methods at the gateway.

#### Error Response Standardization
```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Invalid input provided",
    "request_id": "req_abc123"
  }
}
```
Never include: stack traces, SQL queries, file paths, internal IPs, framework versions, or environment variables.

### Testing Checklist

- [ ] Test CORS with unauthorized origins
- [ ] Verify error responses don't leak internals
- [ ] Test with unnecessary HTTP methods (TRACE, PUT, DELETE)
- [ ] Verify TLS configuration (testssl.sh)
- [ ] Audit API gateway configuration against hardened baseline
- [ ] Verify security headers (CSP, HSTS, X-Content-Type-Options)
