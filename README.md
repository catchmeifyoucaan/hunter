# Hunter - Automated Bug Bounty Platform

**Safe, high-velocity, high-quality bug hunting at scale with AI-powered triage.**

Hunter is an automated bug bounty platform that combines safe nuclei scanning, AI-powered vulnerability triage, and multi-layer confirmation to find security issues while maintaining a false positive rate below 2%.

---

## 🎯 Key Features

### Safety-First Scanning
- **4-tier template system** with safety controls
- **Tier 0-2**: Always safe, non-invasive checks
- **Tier 3**: Disabled by default, requires explicit authorization
- **Rate limiting** and scope enforcement built-in

### AI-Powered Triage
- **Claude integration** for intelligent parsing and scoring
- Automated severity classification and confidence scoring
- Non-exploit PoC stub generation
- False positive prediction

### Multi-Layer Confirmation
- **2+ independent verification methods** for high/critical findings
- Fingerprint-gated scanning (only run relevant checks)
- Delayed re-checks to eliminate transient issues
- Cross-host correlation for noise detection

### High Performance
- **Scales to tens of thousands of subdomains**
- Async DNS resolution and HTTP fingerprinting
- Distributed worker architecture with Celery
- Sub-10 minute time-to-notify for high-confidence findings

### Compliance & Audit
- Full audit logging of all actions
- Program-level authorization tracking
- Scan ID headers for traceability
- Respects scope, rate limits, and robots.txt

---

## 🏗️ Architecture

```
┌─────────────┐
│  Control    │──→ FastAPI REST API
│  Plane      │    Manages programs, assets, findings
└─────────────┘
      │
      ↓
┌─────────────┐
│  Job Queue  │──→ Redis + Celery
│             │    Routes tasks to specialized workers
└─────────────┘
      │
      ↓
┌─────────────────────────────────────────┐
│  Workers (Docker containers)            │
│  ┌────────┐  ┌────────┐  ┌────────┐   │
│  │Discovery│  │  Scan  │  │ Triage │   │
│  └────────┘  └────────┘  └────────┘   │
└─────────────────────────────────────────┘
      │             │            │
      ↓             ↓            ↓
┌──────────┐  ┌──────────┐  ┌──────────┐
│Subfinder │  │  Nuclei  │  │  Claude  │
│  Amass   │  │  httpx   │  │ Telegram │
└──────────┘  └──────────┘  └──────────┘
```

### Components

1. **Control Plane API** (FastAPI)
   - Program management
   - Asset inventory
   - Finding dashboard
   - Template management

2. **Discovery Layer**
   - Subdomain enumeration (subfinder, amass)
   - DNS resolution (async, high-throughput)
   - Scope filtering

3. **Fingerprinting Layer**
   - HTTP technology detection
   - CDN/cloud provider identification
   - Framework detection

4. **Scanner Workers**
   - Nuclei integration with safety controls
   - Template tier enforcement
   - Rate limiting per host

5. **Confirmation Engine**
   - Multi-method verification
   - Delayed re-checks
   - AI-based FP prediction

6. **AI Triage (Claude)**
   - Parse scanner output to normalized findings
   - Score severity and confidence
   - Generate PoC stubs (non-exploit)

7. **Notification (Telegram)**
   - Real-time alerts to private channel
   - Interactive buttons (Acknowledge, Assign, Mark FP)
   - Evidence masking for sensitive data

---

## 🚀 Quick Start

### Prerequisites

- Docker and Docker Compose
- Python 3.10+
- PostgreSQL 15+
- Redis 7+
- Anthropic API key (for Claude)
- Telegram bot token

### Installation

1. **Clone the repository**

```bash
git clone <repository-url>
cd hunter
```

2. **Configure environment**

```bash
cp .env.example .env
# Edit .env and add your API keys
```

Required variables:
- `ANTHROPIC_API_KEY`: Your Claude API key
- `TELEGRAM_BOT_TOKEN`: Your Telegram bot token
- `TELEGRAM_PRIVATE_CHAT_ID`: Your private Telegram chat ID

3. **Start services with Docker Compose**

```bash
docker-compose up -d
```

This starts:
- PostgreSQL database
- Redis (queue broker)
- API server (port 8000)
- 3 worker pools (discovery, scan, triage)
- Prometheus (metrics, port 9090)
- Grafana (dashboards, port 3000)

4. **Initialize database**

```bash
docker-compose exec api alembic upgrade head
```

5. **Access the API**

- API: http://localhost:8000
- API Docs: http://localhost:8000/docs
- Grafana: http://localhost:3000 (admin/admin)
- Prometheus: http://localhost:9090

---

## 📖 Usage

### 1. Create a Program

```bash
curl -X POST http://localhost:8000/api/v1/programs \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Example Corp Bug Bounty",
    "platform": "hackerone",
    "scope_json": {
      "in_scope": ["*.example.com", "api.example.com"],
      "out_of_scope": ["test.example.com"]
    },
    "authorization_status": "authorized",
    "rate_policy": {
      "max_requests_per_second": 10
    },
    "enabled_template_tiers": [0, 1, 2]
  }'
```

### 2. Start Discovery

Use the Celery task system to kick off subdomain enumeration:

```python
from src.queue.tasks.discovery import enumerate_subdomains_task

# Queue discovery task
task = enumerate_subdomains_task.delay(
    program_id="<program-uuid>",
    domain="example.com"
)

# Check status
print(task.status)
```

### 3. Monitor Findings

```bash
# List all findings
curl http://localhost:8000/api/v1/findings

# Filter by severity
curl http://localhost:8000/api/v1/findings?severity=critical

# Get finding details
curl http://localhost:8000/api/v1/findings/<finding-uuid>
```

### 4. Review Alerts in Telegram

High/critical findings are automatically sent to your configured Telegram channel with:
- Severity and confidence score
- Asset and vulnerability type
- Evidence snippet
- Interactive action buttons

---

## 🧪 Testing

### Run Unit Tests

```bash
pytest tests/unit -v
```

### Run Integration Tests

```bash
pytest tests/integration -v
```

### Test Against Sandbox

```bash
# Start a vulnerable test app (e.g., OWASP Juice Shop)
docker run -d -p 3001:3000 bkimminich/juice-shop

# Run templates against it
python scripts/test_templates.py --target http://localhost:3001
```

---

## 📊 Metrics & Monitoring

Hunter exposes Prometheus metrics at `/metrics`:

### Key Metrics

- `hunter_scans_total` - Total scans executed
- `hunter_findings_total{severity}` - Findings by severity
- `hunter_false_positives_total` - Confirmed false positives
- `hunter_fp_rate{severity}` - False positive rate by severity
- `hunter_scan_duration_seconds` - Scan execution time
- `hunter_time_to_notify_seconds` - Time from discovery to alert

### Grafana Dashboards

Pre-built dashboards for:
- Scanner performance and throughput
- Finding pipeline (discovery → triage → notify)
- False positive rates
- Worker health and queue depth

---

## 🛡️ Nuclei Template Safety Policy

Hunter uses a **4-tier safety classification** for all nuclei templates:

### Tier 0: Fingerprint (Always Safe)
- Technology detection only
- No payloads, read-only probes
- **Example:** Detect nginx/apache versions

### Tier 1: Fast Detect (Non-Invasive)
- Safe vulnerability checks
- No exploitation attempts
- **Example:** Detect public S3 buckets, exposed .git

### Tier 2: Confirmation (Conservative)
- Secondary verification of findings
- Still safe and idempotent
- **Example:** Re-check S3 bucket with HEAD request

### Tier 3: Restricted (Disabled by Default)
- Active exploitation or high-risk checks
- **Requires explicit written authorization**
- **Never runs automatically**

See [templates/TEMPLATE_POLICY.md](templates/TEMPLATE_POLICY.md) for full policy.

---

## 🎯 False Positive Targets

Hunter targets **sub-2% false positive rates** for critical/high findings:

| Severity | Target FP Rate |
|----------|----------------|
| Critical | ≤ 1% |
| High     | ≤ 2% |
| Medium   | ≤ 5% |
| Low/Info | ≤ 10% |

**Techniques used:**
- Multi-layer confirmation (2+ independent methods)
- AI-based FP prediction
- Fingerprint gating
- Cross-host correlation
- Human review for critical findings

---

## ⚙️ Configuration

### Program Configuration

Each program can configure:

- **Scope:** In-scope and out-of-scope assets (wildcard support)
- **Rate Policy:** Max requests/sec, concurrency limits
- **Template Tiers:** Which tiers are allowed (0, 1, 2)
- **Authorization:** Link to consent documents
- **Contact:** Emergency contact info

### Worker Configuration

Control worker behavior via environment variables:

```bash
WORKER_CONCURRENCY=10          # Parallel tasks per worker
MAX_REQUESTS_PER_HOST=5        # Max concurrent requests to one host
NUCLEI_RATE_LIMIT=150          # Requests/sec for nuclei
CONFIRMATION_REQUIRED_PASSES=2 # Independent confirmations needed
```

---

## 🚦 Scaling Guide

### Small Deployment (10k subdomains/month)

**Infrastructure:**
- 1x t3.small API server
- 1x db.t3.medium RDS
- 2x t3.large worker nodes (spot)

**Cost:** ~$150-300/month

### Medium Deployment (100k subdomains/month)

**Infrastructure:**
- 2x t3.medium API servers (behind ALB)
- 1x db.m5.large RDS (Multi-AZ)
- Auto-scaling group: 4-12 c5.large workers (spot)

**Cost:** ~$800-1500/month

### Large Deployment (Spotify scale)

**Infrastructure:**
- ECS Fargate or EKS cluster
- Aurora PostgreSQL Serverless
- 20-100 worker nodes (spot instances)
- Multi-region deployment

**Cost:** ~$3000-8000/month

---

## 🔒 Security & Compliance

### Authorization

- Each program must have documented authorization
- Store consent documents in `authorization_docs_link`
- Audit logs track all scanning activity

### Scope Enforcement

- Automatic scope filtering before scanning
- Out-of-scope assets never scanned
- Wildcard scope matching (e.g., `*.example.com`)

### Rate Limiting

- Per-host concurrency limits
- Global rate limiting via nuclei
- Exponential backoff on 429/503

### Audit Trail

All actions logged to `audit_logs` table:
- Who performed the action
- What was done
- When it occurred
- Result (success/failure)

### Secrets Management

- Use environment variables for sensitive data
- AWS Secrets Manager integration available
- Never commit credentials to git

---

## 🤝 Contributing

### Adding New Templates

1. Create template in appropriate tier directory
2. Test against sandbox environment
3. Submit PR with safety review checklist
4. Template reviewed and approved before enabling

### Development Setup

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run linters
black src/
ruff check src/

# Type checking
mypy src/
```

---

## 📚 Documentation

- [Template Safety Policy](templates/TEMPLATE_POLICY.md)
- [API Documentation](http://localhost:8000/docs) (when running)
- [Architecture Deep Dive](docs/architecture.md)
- [Deployment Guide](docs/deployment.md)
- [Testing Guide](docs/testing.md)

---

## 📝 License

[Add your license here]

---

## 🙏 Acknowledgments

Built with:
- [Nuclei](https://github.com/projectdiscovery/nuclei) - Vulnerability scanner
- [FastAPI](https://fastapi.tiangolo.com/) - API framework
- [Celery](https://docs.celeryq.dev/) - Distributed task queue
- [Claude](https://www.anthropic.com/claude) - AI triage
- [Subfinder](https://github.com/projectdiscovery/subfinder) - Subdomain enumeration
- [Amass](https://github.com/owasp-amass/amass) - Subdomain discovery

---

## 📞 Support

For issues and questions:
- GitHub Issues: [Create an issue]
- Documentation: [Link to docs]
- Security: [security@example.com]

---

**⚠️ Important:** Hunter is designed for **authorized security testing only**. Always ensure you have proper authorization before scanning any targets. Respect program scopes, rate limits, and legal boundaries.
