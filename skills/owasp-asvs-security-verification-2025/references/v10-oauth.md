# V10: OAuth and OIDC — Full Requirements

## Documentation Requirements

Document the OAuth/OIDC implementation, including:
- Which OAuth flows are used and for which clients
- Authorization server configuration
- Scope definitions and consent model
- Token storage strategy per client type

## Requirements

### V10.1 — OAuth Flow Security

| ID | Level | Requirement |
|----|-------|------------|
| V10.1.1 | L1 | Authorization Code flow is used (Implicit flow is not used) |
| V10.1.2 | L1 | PKCE is required for public clients (SPAs, mobile, desktop) |
| V10.1.3 | L1 | Redirect URIs are validated against a strict allow-list (no wildcards) |
| V10.1.4 | L1 | State parameter is used and validated to prevent CSRF |
| V10.1.5 | L2 | Exact redirect URI matching is enforced (no subdirectory matching) |

### V10.2 — Token Management

| ID | Level | Requirement |
|----|-------|------------|
| V10.2.1 | L1 | Access tokens have a short lifetime |
| V10.2.2 | L2 | Refresh tokens are rotated on each use |
| V10.2.3 | L2 | Scopes are minimized to the permissions actually needed |
| V10.2.4 | L2 | Refresh tokens are bound to the client that requested them |
| V10.2.5 | L3 | DPoP or mTLS sender-constrains access tokens |

### V10.3 — Authorization Server Security

| ID | Level | Requirement |
|----|-------|------------|
| V10.3.1 | L2 | Consent is required for third-party clients |
| V10.3.2 | L2 | Token introspection or revocation endpoints are protected |
| V10.3.3 | L3 | Pushed Authorization Requests (PAR) are supported for high-security flows |

## Verification Methods

- Test OAuth flows with missing PKCE, invalid redirect URIs, missing state
- Test token refresh rotation and revocation
- Verify scope enforcement (request more scopes than granted)
- Test redirect URI manipulation (open redirect, subdirectory bypass)
