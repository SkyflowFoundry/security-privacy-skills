# V3: Web Frontend Security — Full Requirements

## Documentation Requirements

Document the frontend security strategy, including:
- Content Security Policy configuration and rationale
- Third-party script inventory and SRI hashes
- DOM manipulation patterns and trusted types usage

## Requirements

### V3.1 — Content Security Policy

| ID | Level | Requirement |
|----|-------|------------|
| V3.1.1 | L1 | CSP is deployed with a policy that restricts script sources |
| V3.1.2 | L1 | CSP blocks inline scripts (`unsafe-inline` is not used for scripts) |
| V3.1.3 | L2 | CSP is in enforcing mode (not report-only in production) |
| V3.1.4 | L2 | CSP uses nonce-based or hash-based script allowance |
| V3.1.5 | L3 | CSP reporting is configured and monitored |

### V3.2 — DOM Security

| ID | Level | Requirement |
|----|-------|------------|
| V3.2.1 | L1 | innerHTML, outerHTML, and document.write are avoided with user-controlled data |
| V3.2.2 | L2 | DOM-based XSS sinks are protected with Trusted Types where supported |
| V3.2.3 | L3 | Trusted Types policy is enforced via CSP `require-trusted-types-for` |

### V3.3 — Frame and Clickjacking Protection

| ID | Level | Requirement |
|----|-------|------------|
| V3.3.1 | L1 | X-Frame-Options or CSP frame-ancestors prevents framing by untrusted origins |
| V3.3.2 | L2 | Sensitive operations require re-authentication or confirmation UI that resists clickjacking |

### V3.4 — Subresource Integrity

| ID | Level | Requirement |
|----|-------|------------|
| V3.4.1 | L1 | Third-party scripts and stylesheets use SRI hashes |
| V3.4.2 | L2 | SRI failures are logged and alerted |

## Verification Methods

- CSP evaluation tools (CSP Evaluator, csp-evaluator.withgoogle.com)
- Browser developer tools to verify CSP enforcement
- DAST scanning for XSS with CSP bypass techniques
- Manual review of DOM manipulation patterns
