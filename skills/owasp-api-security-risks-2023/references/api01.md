# API1:2023 — Broken Object Level Authorization (BOLA)

### Attack Mechanics

**ID Enumeration**
Sequential or predictable IDs (auto-increment integers) allow attackers to iterate through all objects. Even UUIDs can be leaked via other endpoints, logs, or URL parameters.

**Relationship Traversal**
APIs that expose relationships between objects (e.g., `/users/1001/orders/5001`) may not enforce authorization at each level. An attacker can access a valid user's orders by guessing order IDs.

**GraphQL Introspection + BOLA**
GraphQL APIs with introspection enabled reveal the full schema, making it easy to identify object types and relationships to target for BOLA attacks.

**Batch/Bulk Endpoints**
Endpoints that accept arrays of IDs (`POST /api/lookup {"ids": [1,2,3,...1000]}`) multiply the impact of BOLA — a single request exfiltrates many records.

### CVE & Incident Examples

- **Peloton API (2021)**: BOLA vulnerability exposed personal data (age, gender, location, workout stats) of any user by modifying user IDs in API calls.
- **US Postal Service (2018)**: BOLA in the Informed Visibility API allowed any authenticated user to query any other user's account details — 60M users exposed.
- **Uber (2019)**: BOLA in driver document API allowed any authenticated user to access any driver's documents by modifying the driver UUID.

### Prevention: Detailed Implementation

#### Authorization Check Pattern
```python
# Every data access must include ownership verification
def get_resource(request, resource_id):
    resource = db.find(resource_id)
    if not resource:
        raise NotFound()  # 404, not 403 — don't confirm existence
    if resource.owner_id != request.user.id:
        raise NotFound()  # Same 404 — no information leakage
    return resource
```

#### Database-Level Enforcement
```sql
-- Always include tenant/user filter in queries
SELECT * FROM orders WHERE id = $1 AND user_id = $2;
-- NOT: SELECT * FROM orders WHERE id = $1;
```

#### Centralized Authorization
Build a single authorization service or function called from every API endpoint:
```python
class AuthorizationService:
    def check_access(self, user, resource_type, resource_id, action):
        # Centralized logic — one place to audit and test
        resource = self.get_resource(resource_type, resource_id)
        if not self.policy.allows(user, resource, action):
            raise NotFound()
```

#### GraphQL Considerations
- Implement field-level authorization in resolvers, not just at the query level.
- Disable introspection in production.
- Validate that nested queries respect authorization at each level.

### Testing Checklist

- [ ] Test every endpoint by replacing object IDs with IDs belonging to other users
- [ ] Test with both sequential integers and UUIDs leaked from other endpoints
- [ ] Test batch/bulk endpoints with mixed authorized and unauthorized IDs
- [ ] Verify GraphQL nested queries enforce authorization at each resolver
- [ ] Confirm unauthorized access returns 404, not 403
- [ ] Test relationship traversal (access child objects via parent IDs of other users)
- [ ] Automate BOLA regression tests in CI/CD
