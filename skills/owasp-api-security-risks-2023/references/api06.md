# API6:2023 — Unrestricted Access to Sensitive Business Flows

### Attack Mechanics

**Ticket/Inventory Scalping**
Bots automate purchasing of limited-inventory items (concert tickets, sneakers, GPU stock) faster than human users, then resell at markup.

**Referral/Reward Abuse**
Attackers automate account creation and referral flows to collect rewards, bonuses, or promotional credits at scale.

**Spam & Fake Account Creation**
Mass account registration for spam, phishing, social engineering, or inflating engagement metrics.

**Content Scraping**
Automated harvesting of pricing data, product catalogs, or proprietary content via API calls.

### Prevention: Detailed Implementation

#### Business Logic Rate Limiting
Apply limits specific to business operations, not just API calls:
- Max purchases per user per time window.
- Min time between account creation from same device/IP.
- Max referrals per account.
- Frequency caps on content access.

#### Bot Detection
- **Device fingerprinting**: Identify automation by browser/device characteristics.
- **Behavioral analysis**: Detect non-human patterns (consistent timing, lack of mouse movement, sequential access patterns).
- **CAPTCHA/proof-of-work**: Add friction to abuse-prone flows.
- **Token-bucket rate limiting**: Allow bursts but enforce average rate.

#### Flow-Specific Protections
- Require email/phone verification for account creation.
- Implement purchase queuing with fair-order guarantees.
- Use one-time-use tokens for promotions and referrals.
- Implement velocity checks on financial transactions.

### Testing Checklist

- [ ] Script automated flows (purchase, registration, referral) and verify limits trigger
- [ ] Test CAPTCHA bypass resistance
- [ ] Verify business logic limits are enforced server-side
- [ ] Test from multiple IPs/devices to verify fingerprinting
- [ ] Monitor for bot-like access patterns in logs
