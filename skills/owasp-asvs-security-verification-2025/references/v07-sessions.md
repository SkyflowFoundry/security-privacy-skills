# V7: Session Management — Full Requirements

## Documentation Requirements

Document the session management strategy, including:
- Session token generation method and entropy
- Session lifecycle (creation, rotation, timeout, termination)
- Cookie configuration (flags, domain, path)
- Concurrent session policy

## Requirements

### V7.1 — Session Token Security

| ID | Level | Requirement |
|----|-------|------------|
| V7.1.1 | L1 | Session tokens are generated with a CSPRNG with ≥128 bits of entropy |
| V7.1.2 | L1 | Session tokens are not exposed in URL parameters |
| V7.1.3 | L1 | Session tokens are not logged |
| V7.1.4 | L2 | Session tokens are bound to client characteristics (IP, user-agent hash) with tolerance for network changes |

### V7.2 — Cookie Configuration

| ID | Level | Requirement |
|----|-------|------------|
| V7.2.1 | L1 | Session cookies use the Secure flag |
| V7.2.2 | L1 | Session cookies use the HttpOnly flag |
| V7.2.3 | L1 | Session cookies use SameSite=Strict or SameSite=Lax |
| V7.2.4 | L2 | Cookie domain and path are set to the minimum scope needed |

### V7.3 — Session Lifecycle

| ID | Level | Requirement |
|----|-------|------------|
| V7.3.1 | L1 | Session ID is rotated after successful authentication |
| V7.3.2 | L1 | Sessions are invalidated server-side on logout |
| V7.3.3 | L2 | Absolute session timeout is enforced (maximum session duration regardless of activity) |
| V7.3.4 | L2 | Idle session timeout is enforced |
| V7.3.5 | L2 | Session is re-validated on privilege change |
| V7.3.6 | L3 | Concurrent session limits are enforced (new login invalidates old sessions or requires confirmation) |

## Verification Methods

- Verify session token entropy (collect tokens, measure randomness)
- Check cookie flags in browser developer tools
- Test session rotation by comparing tokens before and after login
- Test server-side invalidation after logout (replay old token)
- Verify timeout enforcement (absolute and idle)
