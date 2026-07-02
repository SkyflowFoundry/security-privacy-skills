# V8: Authorization — Full Requirements

## Documentation Requirements

Document the authorization model, including:
- Access control model (RBAC, ABAC, or hybrid)
- Role definitions and permission mappings
- Resource ownership model
- Administrative access policy

## Requirements

### V8.1 — Access Control Fundamentals

| ID | Level | Requirement |
|----|-------|------------|
| V8.1.1 | L1 | Access control is enforced server-side on every request |
| V8.1.2 | L1 | Deny by default — access requires an explicit permission grant |
| V8.1.3 | L1 | Access control checks cannot be bypassed by modifying request parameters, URLs, or HTTP methods |
| V8.1.4 | L2 | Access control uses a centralized mechanism (not scattered checks) |

### V8.2 — Resource-Level Authorization

| ID | Level | Requirement |
|----|-------|------------|
| V8.2.1 | L1 | Users can only access resources they own or are explicitly authorized to access |
| V8.2.2 | L1 | List and search endpoints filter results by the authenticated user's permissions |
| V8.2.3 | L2 | Bulk/batch operations enforce authorization on each item individually |
| V8.2.4 | L3 | Resource-level authorization decisions are logged for audit |

### V8.3 — Administrative Authorization

| ID | Level | Requirement |
|----|-------|------------|
| V8.3.1 | L1 | Administrative functions are restricted to administrative roles |
| V8.3.2 | L2 | Administrative actions require re-authentication or MFA |
| V8.3.3 | L3 | Administrative access is time-limited and scoped (just-in-time access) |

## Verification Methods

- BOLA/BFLA testing (access other users' resources, admin endpoints as regular user)
- Verify every endpoint enforces authorization for every HTTP method
- Test bulk/batch endpoints with mixed authorized/unauthorized items
- Verify administrative access restrictions
