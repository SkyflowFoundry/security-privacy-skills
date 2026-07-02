# V9: Self-Contained Tokens — Full Requirements

## Documentation Requirements

Document the token strategy, including:
- Token format (JWT, PASETO, other)
- Signing algorithm and key management
- Token lifetime and refresh strategy
- Claims included and their purpose

## Requirements

### V9.1 — Token Validation

| ID | Level | Requirement |
|----|-------|------------|
| V9.1.1 | L1 | Token signatures are verified using a trusted key |
| V9.1.2 | L1 | `alg: none` is rejected; algorithm is validated against an allow-list |
| V9.1.3 | L1 | Token expiration (`exp`) is validated and enforced |
| V9.1.4 | L1 | Issuer (`iss`) and audience (`aud`) claims are validated |
| V9.1.5 | L2 | `nbf` (not before) claim is validated when present |

### V9.2 — Token Content

| ID | Level | Requirement |
|----|-------|------------|
| V9.2.1 | L1 | Sensitive data (passwords, PII, secrets) is not stored in token claims |
| V9.2.2 | L2 | Tokens use asymmetric algorithms (RS256, ES256) for cross-service verification |
| V9.2.3 | L2 | Token claims include only the minimum data needed for authorization |
| V9.2.4 | L3 | JWE (encrypted JWT) is used when claims contain sensitive information |

### V9.3 — Token Lifecycle

| ID | Level | Requirement |
|----|-------|------------|
| V9.3.1 | L1 | Access tokens have a short lifetime (≤15 minutes recommended) |
| V9.3.2 | L2 | Refresh tokens are rotated on each use (one-time use) |
| V9.3.3 | L2 | Token revocation is supported (deny-list or short-lived tokens) |
| V9.3.4 | L3 | Sender-constrained tokens (DPoP, mTLS) bind tokens to the presenting client |

## Verification Methods

- Test JWT with `alg: none`, modified claims, expired tokens
- Verify signature validation with a different key
- Test refresh token rotation (reuse old refresh token)
- Verify token revocation after logout/password change
