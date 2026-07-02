# API4:2023 — Unrestricted Resource Consumption

### Attack Mechanics

**Missing Rate Limiting**
APIs without per-user, per-IP, or per-API-key rate limits allow brute force attacks, credential stuffing, and automated data harvesting.

**Unbounded Pagination**
APIs that accept `page_size=999999999` or return all records without pagination limits allow full dataset exfiltration in a single request.

**Resource-Intensive Operations**
Expensive operations (report generation, file conversion, complex queries) without resource caps allow attackers to exhaust server CPU, memory, or I/O.

**GraphQL Query Complexity**
Deeply nested or wide GraphQL queries that fan out exponentially can overwhelm the server with a single request.

**File Upload Abuse**
Missing file size limits, file count limits, or storage quotas allow attackers to exhaust disk space or trigger cloud storage costs.

### Prevention: Detailed Implementation

#### Rate Limiting Strategy
Apply rate limits at multiple levels:
- **Global**: Maximum requests per second across all clients (infrastructure protection).
- **Per-IP**: Prevent single-source abuse.
- **Per-user/API-key**: Prevent authenticated abuse.
- **Per-endpoint**: Tighter limits on sensitive endpoints (auth, password reset, OTP).

#### Pagination Enforcement
```python
MAX_PAGE_SIZE = 100

@app.get("/users")
def list_users(page: int = 1, page_size: int = 20):
    page_size = min(page_size, MAX_PAGE_SIZE)
    offset = (page - 1) * page_size
    return db.users.find().skip(offset).limit(page_size)
```

#### GraphQL Protection
- **Query depth limiting**: Reject queries deeper than N levels (typically 5-10).
- **Query complexity analysis**: Assign cost to each field/resolver; reject queries exceeding a cost budget.
- **Field count limiting**: Cap the number of fields per query.
- **Timeout enforcement**: Kill queries exceeding a time limit.

#### Cloud Cost Protection
- Set billing alerts and hard spending caps on cloud resources.
- Use auto-scaling with upper bounds (max instances, max storage).
- Monitor API-triggered resource consumption and alert on anomalies.

### Testing Checklist

- [ ] Test endpoints without rate limits — send rapid concurrent requests
- [ ] Test pagination with `page_size` values of 0, -1, MAX_INT
- [ ] Test resource-intensive endpoints with expensive parameters
- [ ] Test GraphQL query depth, width, and complexity limits
- [ ] Test file upload with oversized files and excessive file counts
- [ ] Verify rate limit headers are returned (X-RateLimit-Limit, X-RateLimit-Remaining)
- [ ] Test that rate-limited responses return 429 with Retry-After header
