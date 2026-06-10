# API3:2023 — Broken Object Property Level Authorization

### Attack Mechanics

**Excessive Data Exposure**
APIs return entire database objects serialized to JSON, including fields the client shouldn't see (internal IDs, roles, balances, SSNs, internal notes, creation metadata).

**Mass Assignment**
APIs accept request bodies with more properties than intended. Attackers add fields like `role`, `isAdmin`, `balance`, `price`, or `verified` to write requests, and the API blindly binds them to the data model.

**GraphQL Over-Fetching**
GraphQL APIs that don't implement field-level authorization allow any authenticated user to query any field on any type, including sensitive internal fields.

### Prevention: Detailed Implementation

#### Response Filtering
```python
# WRONG: Returning raw database model
@app.get("/users/{id}")
def get_user(id):
    return db.users.find(id).to_dict()  # Exposes all fields

# CORRECT: Explicit response schema
class UserResponse(BaseModel):
    id: str
    name: str
    email: str
    # SSN, role, internal_notes NOT included

@app.get("/users/{id}", response_model=UserResponse)
def get_user(id):
    user = db.users.find(id)
    return UserResponse.from_orm(user)
```

#### Mass Assignment Prevention
```python
# WRONG: Binding all request fields to model
@app.put("/users/{id}")
def update_user(id, body: dict):
    db.users.update(id, body)  # Accepts ANY field

# CORRECT: Explicit update schema
class UserUpdate(BaseModel):
    name: str | None = None
    email: str | None = None
    # role, isAdmin, balance NOT accepted

@app.put("/users/{id}")
def update_user(id, body: UserUpdate):
    db.users.update(id, body.dict(exclude_unset=True))
```

#### Role-Based Response Filtering
Different roles should receive different response schemas:
- Regular user sees: name, email, avatar
- Admin sees: name, email, avatar, role, created_at, last_login, internal_notes
- Implement this via response serializers that filter fields based on the authenticated user's role.

### Testing Checklist

- [ ] Compare API responses against documented schema — flag undocumented fields
- [ ] Test mass assignment by adding unexpected fields to write requests (role, isAdmin, price, balance)
- [ ] Verify different user roles receive appropriately filtered responses
- [ ] Test GraphQL field-level authorization (query sensitive fields as unprivileged user)
- [ ] Verify requests with unexpected properties are rejected (not silently ignored)
