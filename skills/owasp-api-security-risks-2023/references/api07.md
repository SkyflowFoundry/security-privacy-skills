# API7:2023 — Server-Side Request Forgery (SSRF)

### Attack Mechanics

**Cloud Metadata Access**
SSRF to cloud metadata endpoints (AWS: `169.254.169.254`, GCP: `metadata.google.internal`, Azure: `169.254.169.254`) returns IAM credentials, instance identity, and configuration data.

**Internal Service Scanning**
SSRF used to probe internal network services (databases, admin panels, monitoring dashboards) that aren't exposed to the internet.

**DNS Rebinding**
Attacker controls a DNS record that initially resolves to an allowed IP, passes validation, then resolves to an internal IP when the server makes the actual request.

**Protocol Smuggling**
SSRF via non-HTTP protocols (`file:///etc/passwd`, `gopher://`, `dict://`) to read files or interact with internal services.

### CVE & Incident Examples

- **Capital One (2019)**: SSRF via misconfigured WAF allowed access to AWS metadata endpoint, leading to exfiltration of 100M customer records.
- **CVE-2021-26855 (Microsoft Exchange ProxyLogon)**: SSRF vulnerability allowed unauthenticated attackers to access internal Exchange services.

### Prevention: Detailed Implementation

#### URL Validation
```python
import ipaddress
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"https"}
BLOCKED_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
]

def validate_url(url):
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ValueError("Only HTTPS allowed")
    # Resolve DNS and check IP BEFORE making request
    ip = socket.getaddrinfo(parsed.hostname, None)[0][4][0]
    ip_obj = ipaddress.ip_address(ip)
    for network in BLOCKED_NETWORKS:
        if ip_obj in network:
            raise ValueError("Internal network access blocked")
    return url
```

#### Infrastructure-Level Protection
- Enforce IMDSv2 on AWS (requires token-based access to metadata).
- Use network segmentation — URL-fetching services should not have access to internal networks.
- Block outbound requests to private IP ranges at the firewall level.
- Disable unnecessary URL schemes at the application level.

### Testing Checklist

- [ ] Test with internal IPs: 127.0.0.1, 10.0.0.1, 172.16.0.1, 192.168.1.1
- [ ] Test cloud metadata endpoints: 169.254.169.254, metadata.google.internal
- [ ] Test non-HTTP schemes: file://, gopher://, dict://
- [ ] Test URL redirects to internal IPs
- [ ] Test DNS rebinding scenarios
- [ ] Verify IMDSv2 is enforced (if on AWS)
- [ ] Test with IPv6 addresses mapping to internal networks
