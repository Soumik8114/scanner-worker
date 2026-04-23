# Security Scanner Worker

A distributed security scanning worker built with **Celery**, **SQLAlchemy**, and **Redis** for automated vulnerability detection across multiple OWASP Top 10 categories.

## Features

- 🔍 **Multi-Scanner Support**: SQLi/XSS, SSL/TLS, Port Scanning, File Upload, Auth Bypass, Misconfiguration
- 📊 **Distributed Architecture**: Celery-based task queue for horizontal scaling
- 💾 **Results Persistence**: PostgreSQL for findings storage with JSON artifacts in S3
- 🚀 **Real-time Monitoring**: Flower integration for task monitoring
- 🐳 **Docker Ready**: Full containerization with docker-compose

## Project Structure

```
scanner-worker/
├── requirements.txt              # Python dependencies
├── Dockerfile                    # Container image definition
├── docker-compose.yml            # Local development stack
├── .env.example                  # Environment variable template
│
├── worker/                       # Main application package
│   ├── __init__.py
│   ├── config.py                # Configuration management
│   ├── celery_app.py            # Celery setup and routing
│   │
│   ├── connections/             # Downstream service handlers
│   │   ├── db.py                # PostgreSQL connection pool
│   │   ├── cache.py             # Redis cache wrapper
│   │   └── s3.py                # AWS S3 client
│   │
│   ├── models/                  # Database schemas
│   │   └── finding.py           # SQLAlchemy models for results
│   │
│   ├── tasks/                   # Celery task definitions
│   │   └── scan_dispatcher.py   # Main task router
│   │
│   └── scanners/                # Security scanning modules
│       ├── base.py              # Base scanner class
│       ├── sqli_xss/            # SQLi/XSS injection engine
│       │   ├── engine.py
│       │   └── payloads/        # Payload dictionaries
│       ├── ssl_tls/             # SSL/TLS certificate auditor
│       │   └── auditor.py
│       ├── port_scanner/        # Network port scanner
│       │   └── nmap_runner.py
│       ├── file_upload/         # Upload bypass detector
│       │   ├── bypass_logic.py
│       │   └── test_files/      # Test payloads
│       └── owasp_top_10/        # Additional checks
│           ├── auth_bypass.py
│           └── misconfig.py
│
└── tests/                       # Unit and integration tests
    ├── test_celery_tasks.py
    └── scanners/
        ├── test_sqli_xss.py
        └── test_port_scanner.py
```

## Installation

### Prerequisites
- Python 3.9+
- Docker & Docker Compose (for containerized setup)
- PostgreSQL 13+
- Redis 6+

### Local Development

1. **Clone the repository**
   ```bash
   git clone <repo-url>
   cd scanner-worker
   ```

2. **Create virtual environment**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment**
   ```bash
   cp .env.example .env
   # Edit .env with your settings
   ```

5. **Initialize database**
   ```bash
   python -c "from worker.connections import init_db; init_db()"
   ```

6. **Start Celery worker**
   ```bash
   celery -A worker.celery_app worker --loglevel=info
   ```

### Docker Compose (Recommended)

1. **Start the full stack**
   ```bash
   docker-compose up -d
   ```

2. **Monitor tasks with Flower**
   ```
   http://localhost:5555
   ```

3. **Access services**
   - PostgreSQL: `localhost:5432`
   - Redis: `localhost:6379`
   - Flower: `http://localhost:5555`

## Usage

### Running Scans Programmatically

```python
from worker.tasks.scan_dispatcher import dispatch_scan

# Dispatch a scan task
result = dispatch_scan(
    target="http://example.com",
    scanner_type="sqli_xss",
    options={"max_payloads": 10, "timeout": 30}
)

print(f"Scan ID: {result['scan_id']}")
print(f"Status: {result['status']}")
```

### Using the Test Script

```bash
python test_manual.py http://testphp.vulnweb.com
```

### Celery Command Line

```bash
# List active tasks
celery -A worker.celery_app inspect active

# Check worker stats
celery -A worker.celery_app inspect stats

# View task history
celery -A worker.celery_app events
```

## Configuration

All configuration is managed through environment variables (see `.env.example`):

| Variable | Purpose | Default |
|----------|---------|---------|
| `DB_URI` | PostgreSQL connection string | `postgresql://...` |
| `REDIS_URL` | Redis cache connection | `redis://localhost:6379/0` |
| `CELERY_BROKER_URL` | Celery message broker | `redis://localhost:6379/0` |
| `AWS_S3_BUCKET` | S3 bucket for artifacts | `scanner-artifacts` |
| `SCANNER_TIMEOUT` | Task timeout in seconds | `30` |
| `LOG_LEVEL` | Logging verbosity | `INFO` |

## Database

### Tables

**findings** - Vulnerability findings
- `id`: Primary key
- `scan_id`: Reference to scan
- `target`: Scanned URL
- `title`, `severity`, `evidence`: Finding details
- `remediation`: Mitigation steps

**scan_results** - Scan execution records
- `scan_id`: Unique scan identifier
- `scanner_name`: Which scanner ran
- `status`: Running/completed/failed
- `findings_count`: Number of issues found
- `result_uri`: S3 location of full results

## Testing

Run unit tests:
```bash
pytest tests/ -v
```

Run specific test:
```bash
pytest tests/scanners/test_sqli_xss.py -v
```

## Monitoring

### Celery Flower Dashboard
Access at `http://localhost:5555` to monitor:
- Active tasks
- Worker health
- Task statistics
- Task history

### Logs

```bash
# Follow worker logs
docker-compose logs -f celery-worker

# View all service logs
docker-compose logs
```

## Security Notes

1. **Never commit** `.env` with real credentials
2. **Use strong** PostgreSQL and Redis passwords in production
3. **Enable SSL/TLS** for database and Redis connections
4. **Restrict** S3 bucket policies to scanner-only access
5. **Rotate** AWS credentials regularly

## Contributing

1. Create feature branch: `git checkout -b feature/scanner-type`
2. Implement scanner following `base.py` interface
3. Add tests in `tests/scanners/`
4. Submit pull request

## License

MIT License - See LICENSE file for details

## Support

For issues and questions, open an issue in the repository or contact the security team.
