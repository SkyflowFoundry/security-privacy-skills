# API2:2023 — Broken Authentication

### Attack Mechanics

**Missing Authentication**
Internal or administrative API endpoints deployed without authentication — accessible to anyone who discovers the URL.

**JWT Algorithm Confusion**
APIs that accept `alg: none` in JWT headers process unsigned tokens. APIs that accept both HMAC and RSA algorithms can be tricked with key confusion attacks.

**API Key Misuse**
API keys used as sole user authentication (they identify applications, not users). API keys transmitted in URL query parameters (logged by proxies and web servers). Shared API keys with no per-user scoping.

**Token Leakage**
Access tokens in URL parameters, Referer headers, browser history, or error logs. Refresh tokens without rotation (a stolen refresh token grants indefinite access).

### Prevention: Detailed Implementation

#### Token Validation
```python
# JWT validation — always enforce algorithm
import jwt

ALLOWED_ALGORITHMS = ["RS256"]  # Never accept "none" or "HS256" for RS keys

def validate_token(token, public_key):
    return jwt.decode(
        token,
        public_key,
        algorithms=ALLOWED_ALGORITHMS,
        audience="my-api",
        issuer="my-auth-server"
    )
```

#### OAuth 2.0 Best Practices
- Use the Authorization Code flow with PKCE for public clients (SPAs, mobile apps).
- Use short-lived access tokens (5–15 minutes).
- Implement refresh token rotation — each refresh token is single-use.
- Store tokens securely (HttpOnly cookies for web, secure storage for mobile).

#### Authentication Checklist
- Enforce authentication on every endpoint (default-deny).
- Use standard protocols (OAuth 2.0 + OIDC) — avoid custom auth schemes.
- Implement rate limiting on auth endpoints (login, token, register, password reset).
- Don't expose credentials in URLs, logs, or error messages.
- Invalidate all tokens on password change, logout, or account compromise.

### Testing Checklist

- [ ] Test every endpoint without authentication headers — verify 401 response
- [ ] Test JWT with `alg: none` — verify rejection
- [ ] Test JWT with modified claims (role, sub, aud) — verify rejection
- [ ] Test expired tokens — verify rejection
- [ ] Verify refresh token rotation (old refresh token rejected after use)
- [ ] Test rate limiting on authentication endpoints
- [ ] Verify API keys are not the sole authentication for user-facing operations
- [ ] Confirm tokens are not exposed in URLs or logs
