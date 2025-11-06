# Nuclei Template Safety Policy

## Overview

All nuclei templates used in Hunter must be reviewed and categorized by safety tier before being enabled. This policy ensures safe, authorized, and compliant security scanning.

## Template Tiers

### Tier 0: Fingerprint (Always Safe)

**Purpose:** Technology and version detection only.

**Characteristics:**
- No payloads sent
- Read-only HTTP GET/HEAD requests
- Only checks headers and response metadata
- Cannot modify server state
- Zero risk of damage

**Examples:**
- Web server detection (nginx, apache)
- Framework fingerprinting
- Version detection
- Path existence checks

**Review Criteria:**
- ✅ Uses only GET or HEAD methods
- ✅ No parameters or payloads
- ✅ Only matches on headers or status codes
- ❌ No POST/PUT/DELETE requests
- ❌ No query parameters with user-controlled values

---

### Tier 1: Fast Detect (Non-Invasive)

**Purpose:** Low-risk vulnerability detection without exploitation.

**Characteristics:**
- Safe probes that don't exploit vulnerabilities
- Idempotent requests (safe to run multiple times)
- Checks for known misconfigurations
- Conditioned on fingerprint matches when possible

**Examples:**
- Public S3 bucket detection (read-only)
- Exposed .git directories
- Publicly accessible admin panels
- Missing security headers
- CORS misconfigurations

**Review Criteria:**
- ✅ Fingerprint-conditioned (only runs if tech matches)
- ✅ Requests are idempotent and safe
- ✅ No exploitation attempts
- ✅ Generic regex patterns are specific enough
- ❌ No payloads that modify state
- ❌ No authentication bypasses
- ❌ No injection attempts

---

### Tier 2: Confirmation (Conservative Validation)

**Purpose:** Confirm findings with additional safe checks.

**Characteristics:**
- Secondary verification of Tier 1 findings
- Different method than original detection
- Still non-invasive and safe
- May use different HTTP client or technique

**Examples:**
- Re-check S3 bucket with HEAD request
- Verify CNAME for subdomain takeover
- Secondary SSRF detection (safe endpoints only)
- Cross-verify with different tool

**Review Criteria:**
- ✅ Confirms existing finding
- ✅ Uses different method than original template
- ✅ Still safe and non-invasive
- ✅ Provides unique evidence
- ❌ Does not escalate risk
- ❌ No active exploitation

---

### Tier 3: Restricted (High-Risk / Active)

**Purpose:** Active exploitation or high-risk checks.

**Status:** **DISABLED BY DEFAULT** - Requires explicit written authorization.

**Characteristics:**
- May modify server state
- Could trigger security alerts
- Requires explicit program authorization
- Must be triggered manually by human, never automatically

**Examples:**
- RCE exploitation
- SQLi with data modification
- Authentication bypass with session creation
- File upload attempts

**Review Criteria:**
- ⚠️ NEVER enable without explicit written authorization
- ⚠️ Must be triggered manually
- ⚠️ Must have human approval for each use
- ⚠️ Must log all executions for audit
- ❌ NEVER run automatically in pipeline

---

## Template Review Checklist

Before enabling any template, reviewer must verify:

### 1. Safety Assessment

- [ ] Template does not send payloads that modify server state
- [ ] Template is idempotent (safe to run multiple times)
- [ ] Template does not attempt authentication bypass
- [ ] Template does not exploit vulnerabilities (Tier 0-2 only)
- [ ] Template respects rate limits

### 2. False Positive Assessment

- [ ] Regex patterns are specific (not generic strings like "error" or "success")
- [ ] Matchers require multiple conditions (AND logic where appropriate)
- [ ] Template is conditioned on fingerprint where applicable
- [ ] Template has been tested against sandbox

### 3. Confirmation Strategy

- [ ] High/Critical findings require at least 2 different confirmation methods
- [ ] Confirmation methods are independent (different tools/techniques)
- [ ] AI classifier reviews finding for FP probability

### 4. Documentation

- [ ] Template has clear description
- [ ] Severity is accurate
- [ ] Author and source are documented
- [ ] Template includes tags for categorization

---

## Template Approval Process

1. **Staging:** New templates added to staging repository
2. **Automated Testing:** CI runs template against sandbox environment
3. **Human Review:** Security engineer reviews using checklist
4. **Approval:** Template moved to appropriate tier directory
5. **Enable:** Template marked as `enabled=true` in database
6. **Monitor:** Track false positive rate and findings quality

---

## False Positive Targets

- **Critical/High Findings:** ≤ 2% false positive rate
- **Medium Findings:** ≤ 5% false positive rate
- **Low/Info Findings:** ≤ 10% false positive rate

Templates exceeding FP targets must be:
1. Improved (better matchers/conditions)
2. Moved to higher tier (requiring confirmation)
3. Disabled if unfixable

---

## Example Violations

### ❌ UNSAFE: Generic Regex

```yaml
matchers:
  - type: regex
    regex:
      - "error|exception|fail"  # TOO GENERIC
```

### ✅ SAFE: Specific Pattern

```yaml
matchers-condition: and
matchers:
  - type: word
    words:
      - "SQL syntax error"
      - "mysql_fetch"
  - type: status
    status:
      - 500
```

---

### ❌ UNSAFE: State-Modifying POST

```yaml
- method: POST
  path:
    - "{{BaseURL}}/api/delete"
  body: '{"id": "test"}'  # MODIFIES STATE
```

### ✅ SAFE: Read-Only Check

```yaml
- method: GET
  path:
    - "{{BaseURL}}/api/users"
  matchers:
    - type: word
      words:
        - '"users":'  # Just checks if endpoint returns user list
```

---

## Monitoring and Metrics

Track these metrics per template:

- **Times Run:** Total executions
- **Findings Generated:** Total findings
- **False Positives:** Confirmed FPs
- **FP Rate:** FP / Findings
- **Last Updated:** Template content hash

Automatically disable templates if:
- FP rate > 50% (clearly broken)
- No findings in 1000+ runs (possibly outdated)
- Content changed (requires re-review)

---

## Authorization Documentation

Each program must document:

1. **Written Authorization:** Link to consent/authorization document
2. **Allowed Template Tiers:** Which tiers are authorized (default: 0, 1, 2)
3. **Scope:** In-scope assets
4. **Rate Limits:** Max requests per second
5. **Contact:** Emergency contact for incidents

Templates in Tier 3 require program-specific authorization and cannot be enabled globally.
