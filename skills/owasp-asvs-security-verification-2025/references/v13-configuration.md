# V13: Configuration — Full Requirements

## Documentation Requirements

Document the configuration management strategy, including:
- Hardened configuration baseline per component
- Secrets management approach
- Environment separation policy
- Configuration deployment and drift detection

## Requirements

### V13.1 — Application Configuration

| ID | Level | Requirement |
|----|-------|------------|
| V13.1.1 | L1 | Default credentials are changed or removed before deployment |
| V13.1.2 | L1 | Debug mode is disabled in production |
| V13.1.3 | L1 | Unnecessary features, ports, services, and accounts are disabled |
| V13.1.4 | L1 | Error messages don't reveal stack traces, file paths, or internal details |
| V13.1.5 | L2 | Configuration is deployed via IaC with version control |
| V13.1.6 | L3 | Configuration drift detection is automated |

### V13.2 — Security Headers

| ID | Level | Requirement |
|----|-------|------------|
| V13.2.1 | L1 | Content-Security-Policy header is set |
| V13.2.2 | L1 | X-Content-Type-Options: nosniff is set |
| V13.2.3 | L1 | Referrer-Policy is set to strict-origin-when-cross-origin or stricter |
| V13.2.4 | L2 | Permissions-Policy restricts unnecessary browser features |

### V13.3 — Secrets Management

| ID | Level | Requirement |
|----|-------|------------|
| V13.3.1 | L1 | Secrets are not stored in source code or version control |
| V13.3.2 | L2 | Secrets are managed via a dedicated secrets manager |
| V13.3.3 | L2 | Different secrets are used per environment |
| V13.3.4 | L3 | Secret rotation is automated |

## Verification Methods

- Scan for default credentials in all components
- Verify debug mode is disabled (test error responses)
- Scan security headers (securityheaders.com, Mozilla Observatory)
- Audit secrets management (no hardcoded secrets, proper rotation)
- Verify environment separation (different configs, different secrets)
