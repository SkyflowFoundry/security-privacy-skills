# V2: Validation and Business Logic — Full Requirements

## Documentation Requirements

Document the input validation strategy, including:
- Which inputs are validated, what validation rules apply
- How business logic constraints are enforced
- Anti-automation measures for sensitive flows

## Requirements

### V2.1 — Input Validation

| ID | Level | Requirement |
|----|-------|------------|
| V2.1.1 | L1 | All input is validated for type, length, range, and format on the server side |
| V2.1.2 | L1 | Structured data (JSON, XML) is validated against a defined schema |
| V2.1.3 | L1 | URL redirects and forwards validate the target against an allow-list |
| V2.1.4 | L2 | Allow-list validation is preferred over deny-list |
| V2.1.5 | L2 | Input validation is applied consistently via shared validation functions |

### V2.2 — Business Logic

| ID | Level | Requirement |
|----|-------|------------|
| V2.2.1 | L1 | Business logic limits are enforced server-side (quantities, prices, frequencies) |
| V2.2.2 | L1 | Business flows execute in sequential step order — steps cannot be skipped |
| V2.2.3 | L2 | Race conditions in business-critical operations are prevented (idempotency, locking) |
| V2.2.4 | L3 | Business logic constraints are verified through automated tests including negative cases |

### V2.3 — Anti-Automation

| ID | Level | Requirement |
|----|-------|------------|
| V2.3.1 | L2 | Anti-automation controls protect sensitive business flows (registration, purchasing, password reset) |
| V2.3.2 | L2 | Rate limiting is applied to input-intensive operations |
| V2.3.3 | L3 | CAPTCHA or proof-of-work is required for high-abuse-risk flows |

## Verification Methods

- Code review of validation functions and business logic constraints
- Testing with boundary values, invalid types, and unexpected formats
- Concurrency testing for race conditions
- Automated testing of business flow step ordering
