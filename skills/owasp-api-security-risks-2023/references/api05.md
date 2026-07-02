# API5:2023 — Broken Function Level Authorization (BFLA)

### Attack Mechanics

**Admin Endpoint Access**
Regular users access admin-only endpoints by guessing or discovering the URL pattern (`/api/admin/`, `/api/internal/`, `/api/v1/management/`).

**HTTP Method Manipulation**
A user authorized for GET requests sends DELETE, PUT, or PATCH to the same endpoint and the API processes it without role verification per method.

**Parameter-Based Privilege Escalation**
Changing query parameters or path segments to access privileged operations: `/api/users?role=admin`, `/api/actions/delete_all`.

### Prevention: Detailed Implementation

#### Role-Permission Matrix
Define a clear matrix and enforce it programmatically:

| Endpoint | GET | POST | PUT | DELETE |
|----------|-----|------|-----|--------|
| /api/users | user, admin | admin | self, admin | admin |
| /api/settings | admin | admin | admin | admin |
| /api/orders | self, admin | user, admin | self, admin | admin |

#### Middleware Enforcement
```python
# Enforce authorization before the handler executes
@app.route("/api/admin/users", methods=["GET", "POST", "DELETE"])
@require_role("admin")
def admin_users():
    ...

@app.route("/api/users/<id>", methods=["GET", "PUT"])
@require_role_or_self("user", "admin")
def user_detail(id):
    ...
```

#### Default-Deny Architecture
- Block all requests by default at the API gateway.
- Explicitly allow only documented endpoints and methods.
- Return 404 (not 405 Method Not Allowed) for unauthorized method/endpoint combinations to avoid confirming the endpoint exists.

### Testing Checklist

- [ ] Test every admin endpoint with non-admin credentials
- [ ] Test every endpoint with all HTTP methods (GET, POST, PUT, PATCH, DELETE, OPTIONS)
- [ ] Replay admin requests with regular user tokens
- [ ] Test API gateway for undocumented endpoint access
- [ ] Verify role checks apply per HTTP method, not just per endpoint
- [ ] Test parameter-based privilege escalation
