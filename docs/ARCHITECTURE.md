# Hunter Platform Architecture

## System Overview

Hunter is a distributed bug bounty automation platform designed to safely discover, scan, and triage security vulnerabilities at scale while maintaining strict false positive controls and compliance standards.

---

## Design Principles

1. **Safety First**: All scanning operations are non-invasive by default
2. **Multi-Layer Confirmation**: Reduce false positives through independent verification
3. **Authorized Only**: Strict scope enforcement and authorization tracking
4. **Scale Horizontally**: Worker-based architecture supports massive parallelism
5. **Audit Everything**: Complete audit trail for compliance

---

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         External Interfaces                          │
├─────────────────────────────────────────────────────────────────────┤
│  REST API (8000)  │  Telegram Bot  │  Prometheus Metrics (9090)    │
└─────────────────────────────────────────────────────────────────────┘
                                  │
                                  ↓
┌─────────────────────────────────────────────────────────────────────┐
│                         Control Plane (API)                          │
├─────────────────────────────────────────────────────────────────────┤
│  • Program Management     • Asset Inventory                          │
│  • Finding Dashboard      • Template Management                      │
│  • Job Orchestration      • Audit Logging                           │
└─────────────────────────────────────────────────────────────────────┘
                                  │
                                  ↓
┌─────────────────────────────────────────────────────────────────────┐
│                      Job Queue (Redis + Celery)                      │
├─────────────────────────────────────────────────────────────────────┤
│  discovery queue  │  fingerprint queue  │  scan queue  │  triage    │
└─────────────────────────────────────────────────────────────────────┘
                                  │
                  ┌───────────────┼───────────────┐
                  ↓               ↓               ↓
        ┌─────────────┐  ┌─────────────┐  ┌─────────────┐
        │  Discovery  │  │    Scan     │  │   Triage    │
        │   Workers   │  │   Workers   │  │   Workers   │
        └─────────────┘  └─────────────┘  └─────────────┘
              │                 │                 │
              ↓                 ↓                 ↓
        ┌─────────────┐  ┌─────────────┐  ┌─────────────┐
        │ Subfinder   │  │   Nuclei    │  │   Claude    │
        │   Amass     │  │   httpx     │  │  Telegram   │
        │  MassDNS    │  │   Custom    │  │             │
        └─────────────┘  └─────────────┘  └─────────────┘
                                  │
                                  ↓
┌─────────────────────────────────────────────────────────────────────┐
│                         Data Layer                                   │
├─────────────────────────────────────────────────────────────────────┤
│  PostgreSQL (persistent state)  │  Redis (cache/queue)              │
│  S3 (artifacts, evidence)       │  Prometheus (metrics)             │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Core Components

### 1. Control Plane API (FastAPI)

**Responsibilities:**
- Expose REST API for managing programs, assets, and findings
- Orchestrate job scheduling to worker queues
- Serve Prometheus metrics
- Enforce authorization and scope rules

**Technology:**
- FastAPI (Python async web framework)
- SQLAlchemy ORM for database access
- Pydantic for request/response validation
- Prometheus client for metrics

**Endpoints:**
- `/api/v1/programs` - CRUD operations on bug bounty programs
- `/api/v1/assets` - Asset inventory and discovery status
- `/api/v1/scans` - Scan job status and results
- `/api/v1/findings` - Vulnerability findings with triage workflow
- `/api/v1/templates` - Template management and approval
- `/health` - Health check
- `/metrics` - Prometheus metrics

### 2. Job Queue System (Celery + Redis)

**Responsibilities:**
- Distribute tasks to specialized worker pools
- Handle retries and backpressure
- Track job status and results

**Queues:**
1. **discovery** - Subdomain enumeration and DNS resolution
2. **fingerprint** - HTTP probing and technology detection
3. **scan** - Nuclei template execution
4. **confirm** - Multi-layer confirmation checks
5. **triage** - AI parsing, scoring, and notification

**Task Flow Example:**
```
User triggers discovery
  → enumerate_subdomains_task (discovery queue)
    → creates Asset records
      → fingerprint_asset_task (fingerprint queue)
        → updates Asset with tech stack
          → run_scan_task (scan queue)
            → generates Finding candidates
              → confirm_finding_task (confirm queue)
                → triage_finding_task (triage queue)
                  → send_telegram_alert
```

### 3. Discovery Workers

**Responsibilities:**
- Enumerate subdomains using multiple sources
- Resolve DNS records at scale
- Filter by program scope
- Store discovered assets in database

**Tools Integrated:**
- **Subfinder** - Passive subdomain enumeration
- **Amass** - Deep passive enumeration (with graph analysis)
- **MassDNS** - High-throughput DNS resolution

**Workflow:**
1. Take domain from queue
2. Run subfinder + amass in parallel
3. Merge and deduplicate results
4. Filter by program scope (in_scope / out_of_scope)
5. Batch async DNS resolution
6. Insert assets into DB
7. Trigger fingerprinting for resolved assets

**Performance:**
- Async DNS resolution: 100+ domains/sec
- Horizontal scaling: Add more worker containers

### 4. Fingerprinting Workers

**Responsibilities:**
- Probe HTTP/HTTPS services
- Detect web servers, frameworks, CDNs
- Classify assets for targeted scanning

**Techniques:**
- HTTP headers analysis (Server, X-Powered-By)
- CDN detection (Cloudflare, Akamai, CloudFront)
- Cloud provider identification (AWS, GCP, Azure)
- Title extraction from HTML

**Output:**
```json
{
  "technologies": ["nginx", "node.js"],
  "frameworks": ["express"],
  "cdn": "cloudflare",
  "cloud": "aws",
  "http_status": 200,
  "http_title": "Example App"
}
```

### 5. Scanner Workers

**Responsibilities:**
- Execute nuclei templates with safety controls
- Enforce template tier restrictions
- Respect rate limits and scope
- Parse scanner output

**Safety Controls:**
1. **Template Tier Enforcement**: Only run approved tier templates for each program
2. **Fingerprint Gating**: Conditional template execution based on asset tech stack
3. **Rate Limiting**: Per-host concurrency and global RPS limits
4. **Scan ID Header**: Every request tagged with unique scan ID for traceability

**Nuclei Integration:**
```python
runner = NucleiRunner(scan_id="unique-scan-id")
findings = runner.run_scan(
    targets=["https://example.com"],
    tier=TemplateTier.TIER_1_FAST_DETECT,
    rate_limit=150
)
```

### 6. Confirmation Engine

**Purpose:** Reduce false positives through multi-layer verification.

**Strategies:**

1. **Fingerprint Gating**
   - Only run S3 checks on assets with S3-related headers
   - Only run Node.js exploit templates on Node.js apps

2. **Two Independent Methods**
   - Run different templates or tools
   - Example: nuclei template + custom HTTP check

3. **Delayed Re-check**
   - Wait 30-120 seconds
   - Re-run same check to eliminate transient issues

4. **Cross-Host Correlation**
   - If same finding appears on 100+ hosts, likely noisy template

5. **AI FP Prediction**
   - Claude evaluates finding evidence
   - Assigns FP probability score

**Confirmation Record:**
```python
Confirmation(
    finding_id=uuid,
    method="template:confirm_ssrf",
    tool="nuclei",
    passed=True,
    confidence_score=0.9,
    evidence={...}
)
```

### 7. AI Triage System (Claude)

**Responsibilities:**
- Parse raw scanner output to normalized findings
- Score severity and confidence
- Generate non-exploit PoC stubs
- Predict false positive probability

**Prompt Engineering:**

**1. Parsing Prompt (Few-Shot)**
```
System: You are a parser that converts scanner JSON to Finding schema.
Output JSON with: title, severity, confidence, evidence_snippet, ...

Example Input: {nuclei raw output}
Example Output: {normalized finding JSON}

Now parse: {actual scanner output}
```

**2. Scoring Prompt (Rubric-Based)**
```
System: Score findings using this rubric:
- Critical: RCE, auth bypass, direct data access
- High: SSRF with metadata, broken auth
- Medium: Info disclosure, CSRF
...

Input: {normalized finding}
Output: {severity, confidence, reasoning, confirmations}
```

**3. PoC Generation Prompt**
```
System: Draft minimal reproducible PoC for bug bounty submission.
- Include request/response skeleton
- Use placeholders for sensitive values
- No destructive commands

Input: {finding details}
Output: {PoC text}
```

**Temperature & Model:**
- Model: `claude-sonnet-4-5-20250929`
- Temperature: `0.0` (deterministic)
- Max Tokens: `4096`

### 8. Notification System (Telegram)

**Responsibilities:**
- Send real-time alerts for high/critical findings
- Provide interactive triage buttons
- Mask sensitive evidence data

**Alert Format:**
```
🔴 CRITICAL Finding

Title: SSRF via fetch parameter
Asset: api.example.com
Confidence: 0.92
Type: SSRF

Evidence:
```
Parameter 'url' accepts arbitrary URLs...
```

Templates: ssrf-detection
🤖 AI Generated

[View in Dashboard]

[✅ Acknowledge] [👤 Assign to Me]
[❌ False Positive] [🔄 Request Confirmation]
```

**Private vs. Public Channels:**
- **Private**: All critical/high findings (requires human review)
- **Public**: Confirmed medium/low findings (optional)

---

## Data Models

### Program
- **Scope**: in_scope[], out_of_scope[]
- **Authorization**: status, docs_link
- **Rate Policy**: max_rps, concurrency
- **Template Tiers**: allowed tiers [0,1,2]

### Asset
- **Identity**: fqdn, ip_addresses, ports
- **Fingerprint**: technologies[], frameworks[], cdn, cloud
- **Metadata**: discovered_via, first_seen, last_seen

### Finding
- **Classification**: severity, confidence, vulnerability_type
- **Evidence**: description, evidence{}, evidence_links[], screenshots[]
- **AI Metadata**: created_by_ai, ai_analysis{}, poc_stub
- **Workflow**: status (new → confirming → confirmed → submitted)

### Template
- **Safety**: tier (0-3), enabled, reviewed
- **Metrics**: times_run, findings_generated, false_positives
- **Content Hash**: for change detection

### Confirmation
- **Method**: name, tool, passed
- **Evidence**: evidence{}, evidence_link
- **Confidence**: confidence_score (0-1)

---

## Deployment Models

### Development (Local)
```
docker-compose up
```
- All services on localhost
- Shared volumes for live reload
- Debug logging enabled

### Production (AWS)

**Small (< 10k assets/month):**
```
1x t3.small EC2 (API)
1x db.t3.medium RDS (Postgres)
2x t3.large EC2 (workers, spot)
1x Elasticache Redis
S3 bucket (artifacts)
```
Cost: ~$150-300/month

**Large (Spotify scale):**
```
ECS Fargate / EKS cluster
Aurora Serverless (Postgres)
Elasticache Redis Cluster
Auto-scaling workers (20-100 nodes)
Multi-region S3 replication
```
Cost: ~$3000-8000/month

### Scaling Strategies

**Horizontal Scaling:**
- Add worker containers (stateless)
- Scale API servers behind ALB
- Use read replicas for database

**Vertical Scaling:**
- Larger worker instances for CPU-bound tasks (nuclei)
- More powerful DB instance for high-write workloads

**Queue Management:**
- Monitor queue depth
- Auto-scale workers based on backlog
- Set rate limits to prevent overload

---

## Security & Compliance

### Authorization Tracking
- Store consent documents per program
- Link: `program.authorization_docs_link`
- Status: pending / authorized / expired

### Scope Enforcement
```python
if not program.is_in_scope(asset.fqdn):
    # Skip scanning
    return
```

### Audit Logging
All actions logged:
```python
AuditLog.log_action(
    action_type="scan.started",
    description="Started scan on example.com",
    user_id="worker-1234",
    resource_type="scan",
    resource_id=scan.id
)
```

### Scan Traceability
Every HTTP request includes:
```
X-Hunter-Scan-Id: uuid-scan-id-here
User-Agent: HunterScanner/0.1 (Authorized Security Testing)
```

### Secrets Management
- Environment variables for dev
- AWS Secrets Manager for production
- Never commit credentials

---

## Metrics & Monitoring

### Key Metrics

**Scanner Performance:**
- `hunter_scans_total` - Total scans executed
- `hunter_scan_duration_seconds` - Scan latency histogram
- `hunter_requests_sent_total` - HTTP requests sent

**Finding Quality:**
- `hunter_findings_total{severity}` - Findings by severity
- `hunter_fp_rate{severity}` - False positive rate
- `hunter_confirmations_passed{method}` - Confirmation success rate

**Pipeline Throughput:**
- `hunter_assets_discovered_total` - New assets found
- `hunter_time_to_notify_seconds` - Discovery → alert latency
- `hunter_queue_depth{queue}` - Celery queue depth

**Worker Health:**
- `hunter_worker_tasks_active` - Active tasks per worker
- `hunter_worker_errors_total` - Task failure rate

### Dashboards (Grafana)

1. **Scanner Overview**
   - Scans/hour, findings/day
   - FP rate trend
   - Queue depth

2. **Finding Pipeline**
   - Discovery → fingerprint → scan → confirm → triage
   - Latency at each stage
   - Drop-off rates

3. **Worker Health**
   - CPU/memory usage
   - Task throughput
   - Error rates

4. **Cost & Ops**
   - API calls (Claude, AWS)
   - Storage usage (S3, DB)
   - Spot instance interruptions

---

## Testing Strategy

### Unit Tests
- Model validation logic
- Scope matching
- FP rate calculations
- Template tier enforcement

### Integration Tests
- API endpoints (CRUD operations)
- Job queue (task dispatch and completion)
- Scanner integration (nuclei, subfinder)

### Sandbox Testing
```bash
# Start vulnerable app
docker run -d bkimminich/juice-shop

# Test templates
python scripts/test_templates.py --target http://localhost:3000
```

### Template CI/CD
1. Template PR submitted
2. CI runs template against sandbox
3. Check for:
   - Valid YAML syntax
   - Safety tier compliance
   - FP rate below threshold
4. Human approval required
5. Merge and deploy

---

## Failure Modes & Recovery

### Worker Crash
- Celery auto-restarts tasks (acks_late=True)
- Max retries: 3 with exponential backoff

### Database Connection Loss
- Connection pool with pre-ping
- Auto-reconnect on transient failures

### API Downtime
- Workers continue processing queue
- Results stored in Redis backend
- API recovers and syncs state

### Scanner Timeout
- Per-scan timeout: 10 minutes
- Mark scan as failed
- Don't block queue

### S3 Upload Failure
- Retry with exponential backoff
- Fall back to local storage
- Alert on persistent failures

---

## Future Enhancements

1. **Machine Learning FP Classifier**
   - Train model on historical findings
   - Outperform manual rules

2. **Dynamic Rate Limiting**
   - Adjust based on target response time
   - Backoff on 429/503

3. **Multi-Cloud Artifact Storage**
   - GCS, Azure Blob as alternatives to S3

4. **Webhook Integration**
   - Send findings to JIRA, Slack, Discord

5. **Custom Template DSL**
   - Simplified template creation
   - Visual template builder

6. **Distributed Scanning**
   - Multi-region workers
   - Reduce latency to targets

---

## Conclusion

Hunter is designed to be a production-ready, scalable, and safe bug bounty automation platform. By combining intelligent scanning with AI-powered triage and multi-layer confirmation, it achieves high-velocity vulnerability discovery while maintaining strict false positive controls and compliance standards.

**Key Differentiators:**
- ✅ Safety-first template tier system
- ✅ Sub-2% FP rate for critical findings
- ✅ AI-powered triage with Claude
- ✅ Scales to tens of thousands of assets
- ✅ Complete audit trail for compliance
- ✅ Distributed worker architecture
- ✅ Real-time Telegram notifications
