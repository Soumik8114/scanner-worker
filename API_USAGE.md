# API Usage Guide

## Getting Started

The Scanner Worker provides a RESTful API for submitting scans and querying results.

### Base URL
```
http://localhost:5000
```

## Endpoints

### 1. Health Check
Check if the API is running.

**Request:**
```
GET /health
```

**Response:**
```json
{
  "status": "healthy"
}
```

---

### 2. Submit a Scan
Queue a new security scan.

**Request:**
```
POST /api/scan
Content-Type: application/json

{
  "target": "http://testphp.vulnweb.com",
  "scanner_type": "sqli_xss",
  "options": {
    "max_payloads": 10,
    "timeout": 30
  }
}
```

**Scanner Types:**
- `sqli_xss` - SQL Injection and Cross-Site Scripting detection
- `ssl_tls` - SSL/TLS certificate and protocol audit
- `port_scan` - Network port scanning
- `file_upload` - Upload bypass detection
- `auth_bypass` - Authentication bypass checks
- `misconfig` - Security misconfiguration detection

**Response (202 Accepted):**
```json
{
  "scan_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "completed",
  "findings_count": 3,
  "duration_seconds": 15.2
}
```

---

### 3. Get Scan Status
Get the status and cached results of a scan.

**Request:**
```
GET /api/scan/550e8400-e29b-41d4-a716-446655440000
```

**Response:**
```json
{
  "scan_id": "550e8400-e29b-41d4-a716-446655440000",
  "target": "http://testphp.vulnweb.com",
  "scanner_name": "sqli_xss",
  "status": "completed",
  "duration_seconds": 15.2,
  "findings_count": 3,
  "created_at": "2026-04-23T10:30:00",
  "completed_at": "2026-04-23T10:30:15"
}
```

---

### 4. Get Scan Findings
Retrieve all vulnerabilities found in a scan.

**Request:**
```
GET /api/scan/550e8400-e29b-41d4-a716-446655440000/findings
```

**Response:**
```json
{
  "scan_id": "550e8400-e29b-41d4-a716-446655440000",
  "findings_count": 3,
  "findings": [
    {
      "id": 1,
      "scan_id": "550e8400-e29b-41d4-a716-446655440000",
      "target": "http://testphp.vulnweb.com",
      "scanner_name": "sqli_xss",
      "title": "SQL Injection in 'id' parameter",
      "description": "The application is vulnerable to SQL injection",
      "severity": "critical",
      "evidence": "' OR '1'='1",
      "remediation": "Use parameterized queries and input validation",
      "cwe": "CWE-89",
      "cvss_score": 9.8,
      "created_at": "2026-04-23T10:30:05"
    }
  ]
}
```

---

### 5. List All Scans
Retrieve paginated list of all scans.

**Request:**
```
GET /api/scans?page=1&per_page=20
```

**Response:**
```json
{
  "total": 150,
  "page": 1,
  "per_page": 20,
  "scans": [
    {
      "scan_id": "550e8400-e29b-41d4-a716-446655440000",
      "target": "http://testphp.vulnweb.com",
      "scanner_name": "sqli_xss",
      "status": "completed",
      "findings_count": 3,
      "duration_seconds": 15.2,
      "created_at": "2026-04-23T10:30:00"
    }
  ]
}
```

---

### 6. Get Statistics
Retrieve scanning statistics across all scans.

**Request:**
```
GET /api/stats
```

**Response:**
```json
{
  "by_status": {
    "completed": 145,
    "running": 3,
    "failed": 2
  },
  "by_scanner": {
    "sqli_xss": 50,
    "ssl_tls": 40,
    "port_scan": 35,
    "file_upload": 15,
    "auth_bypass": 10,
    "misconfig": 5
  },
  "by_severity": {
    "critical": 25,
    "high": 45,
    "medium": 55,
    "low": 30,
    "info": 15
  }
}
```

---

## Error Responses

### 400 Bad Request
```json
{
  "error": "Missing target or scanner_type"
}
```

### 404 Not Found
```json
{
  "error": "Scan not found"
}
```

### 500 Internal Server Error
```json
{
  "error": "Internal server error"
}
```

---

## Example Usage with cURL

### Submit a scan
```bash
curl -X POST http://localhost:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "target": "http://example.com",
    "scanner_type": "sqli_xss",
    "options": {"max_payloads": 5}
  }'
```

### Check scan status
```bash
curl http://localhost:5000/api/scan/550e8400-e29b-41d4-a716-446655440000
```

### Get findings
```bash
curl http://localhost:5000/api/scan/550e8400-e29b-41d4-a716-446655440000/findings
```

### Get statistics
```bash
curl http://localhost:5000/api/stats
```

---

## Example Usage with Python

```python
import requests
import json

API_URL = "http://localhost:5000"

# Submit a scan
response = requests.post(
    f"{API_URL}/api/scan",
    json={
        "target": "http://example.com",
        "scanner_type": "sqli_xss",
        "options": {"max_payloads": 10}
    }
)

result = response.json()
scan_id = result["scan_id"]
print(f"Scan submitted: {scan_id}")

# Poll for results
import time
while True:
    status_response = requests.get(f"{API_URL}/api/scan/{scan_id}")
    status = status_response.json()
    
    if status["status"] != "running":
        break
    
    print(f"Scan status: {status['status']}")
    time.sleep(2)

# Get findings
findings_response = requests.get(f"{API_URL}/api/scan/{scan_id}/findings")
findings = findings_response.json()

print(f"Found {findings['findings_count']} vulnerabilities:")
for finding in findings["findings"]:
    print(f"  [{finding['severity']}] {finding['title']}")
```

---

## Rate Limiting & Best Practices

1. **Asynchronous**: Scans run asynchronously; use polling or webhooks
2. **Timeouts**: Scans timeout after configured duration (default: 30s)
3. **Limits**: Keep max_payloads reasonable (5-20 for quick scans)
4. **Caching**: Results cached in Redis for 24 hours
5. **Database**: Findings stored in PostgreSQL for long-term analysis

---

## Running the API

### Development
```bash
FLASK_APP=worker.api FLASK_ENV=development flask run --reload
```

### Production
```bash
gunicorn -w 4 -b 0.0.0.0:5000 worker.api:app
```

### With Docker
```bash
docker-compose up -d
# API runs on port 5000 by default
```

---

For more information, see [README.md](../README.md)
