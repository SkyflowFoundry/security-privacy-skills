# V11: Cryptography — Full Requirements

## Documentation Requirements

Document the cryptographic strategy, including:
- Approved algorithms and key sizes
- Key management procedures (generation, storage, rotation, destruction)
- Random number generation approach
- Crypto library selection rationale

## Requirements

### V11.1 — Algorithm Selection

| ID | Level | Requirement |
|----|-------|------------|
| V11.1.1 | L1 | Only NIST-approved or equivalent algorithms are used |
| V11.1.2 | L1 | Deprecated algorithms (MD5, SHA-1, DES, RC4) are not used for any security purpose |
| V11.1.3 | L1 | AES key size is ≥256 bits; RSA key size is ≥2048 bits; ECC key size is ≥256 bits |
| V11.1.4 | L2 | Authenticated encryption modes are used (GCM, CCM) rather than unauthenticated modes (ECB, CBC without HMAC) |
| V11.1.5 | L3 | Cryptographic agility — algorithms can be swapped without architectural changes |

### V11.2 — Key Management

| ID | Level | Requirement |
|----|-------|------------|
| V11.2.1 | L1 | Cryptographic keys are not hardcoded in source code |
| V11.2.2 | L1 | Keys are not stored in version control |
| V11.2.3 | L2 | Keys are stored in a secrets manager or HSM |
| V11.2.4 | L2 | Key rotation procedures are documented and tested |
| V11.2.5 | L2 | Different keys are used per environment (dev, staging, prod) |
| V11.2.6 | L3 | Key destruction procedures ensure cryptographic erasure |

### V11.3 — Random Number Generation

| ID | Level | Requirement |
|----|-------|------------|
| V11.3.1 | L1 | All security-relevant random values use a CSPRNG |
| V11.3.2 | L1 | Non-cryptographic PRNGs (Math.random, rand()) are not used for security purposes |
| V11.3.3 | L2 | CSPRNG output is not seeded with predictable values |

## Verification Methods

- SAST scanning for deprecated algorithms and hardcoded keys
- Secret scanning in version control (truffleHog, gitleaks)
- Configuration audit of TLS cipher suites
- Code review of random number generation usage
- Key management procedure audit
