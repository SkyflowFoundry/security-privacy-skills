# V6: Authentication — Full Requirements

## Documentation Requirements

Document the authentication strategy, including:
- Authentication flows (login, registration, password reset, MFA enrollment)
- Password policy and credential storage algorithm
- MFA methods supported and enforcement policy
- Account recovery procedures

## Requirements

### V6.1 — Password Security

| ID | Level | Requirement |
|----|-------|------------|
| V6.1.1 | L1 | Minimum password length is 8 characters; no maximum below 64 |
| V6.1.2 | L1 | Passwords are checked against a breached password list (HIBP or equivalent) |
| V6.1.3 | L1 | Password complexity rules are not enforced (length > complexity per NIST SP 800-63B) |
| V6.1.4 | L1 | Periodic password rotation is not required |
| V6.1.5 | L2 | Password strength meter provides real-time feedback during registration |

### V6.2 — Credential Storage

| ID | Level | Requirement |
|----|-------|------------|
| V6.2.1 | L1 | Passwords are hashed with Argon2id, bcrypt, or scrypt |
| V6.2.2 | L1 | Work factors are tuned to current hardware (bcrypt cost ≥12, Argon2id m≥47104/t≥1/p≥1) |
| V6.2.3 | L1 | Unique per-password salts are used (framework-managed, not manual) |
| V6.2.4 | L2 | Credential storage algorithm can be upgraded without requiring all users to reset passwords |

### V6.3 — Multi-Factor Authentication

| ID | Level | Requirement |
|----|-------|------------|
| V6.3.1 | L2 | MFA is available for all user accounts |
| V6.3.2 | L2 | MFA is required for administrative and privileged access |
| V6.3.3 | L2 | MFA recovery does not bypass MFA entirely |
| V6.3.4 | L3 | Hardware-based authentication (WebAuthn/FIDO2) is supported |
| V6.3.5 | L3 | Phishing-resistant MFA is available (WebAuthn, not SMS) |

### V6.4 — Authentication Flows

| ID | Level | Requirement |
|----|-------|------------|
| V6.4.1 | L1 | Authentication failures return generic messages |
| V6.4.2 | L1 | Login forms are resistant to credential stuffing (rate limiting, lockout) |
| V6.4.3 | L2 | Password reset uses secure, time-limited, single-use tokens |
| V6.4.4 | L2 | Password reset doesn't reveal whether the email/username exists |
| V6.4.5 | L3 | Step-up authentication is required for sensitive operations |

## Verification Methods

- Test password policy enforcement (length, breached password rejection)
- Verify credential hashing algorithm and work factor
- Test MFA enrollment, verification, and recovery flows
- Test credential stuffing resistance (rate limiting, lockout behavior)
- Test password reset token predictability, expiration, and single-use enforcement
