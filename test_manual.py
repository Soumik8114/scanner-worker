# test_manual.py
import sys
import json
import logging
from worker.scanners import (
    SQLiXSSScanner,
    SSLTLSAuditor,
    PortScanner,
    FileUploadScanner,
    MisconfigScanner,
    AuthBypassScanner,
    SCANNER_REGISTRY,
)

logging.basicConfig(level=logging.INFO, format="%(name)s — %(levelname)s — %(message)s")

TARGET = sys.argv[1] if len(sys.argv) > 1 else "http://testphp.vulnweb.com"

# Pick which scanners to run
SCANNERS_TO_RUN = [
    SQLiXSSScanner(TARGET, options={"max_payloads": 5, "timeout": 10}),
    SSLTLSAuditor(TARGET, options={"check_legacy_protocols": True}),
    MisconfigScanner(TARGET),
    AuthBypassScanner(TARGET),
    PortScanner(TARGET, options={"mode": "quick"}),
    FileUploadScanner(TARGET),  # uncomment only if the site has an upload form
]

for scanner in SCANNERS_TO_RUN:
    print(f"\n{'='*60}")
    print(f"  Running: {scanner.NAME.upper()} on {TARGET}")
    print(f"{'='*60}")

    result = scanner.execute()

    print(f"Status   : {result.status.value}")
    print(f"Duration : {result.duration_seconds}s")
    print(f"Findings : {len(result.findings)}")
    if result.errors:
        print(f"Errors   : {result.errors}")

    for f in result.findings:
        print(f"\n  [{f.severity.value.upper()}] {f.title}")
        print(f"  Evidence   : {f.evidence}")
        print(f"  Remediation: {f.remediation}")

    # Full JSON dump if you want to inspect everything
    with open(f"result_{scanner.NAME}.json", "w") as fp:
        json.dump(result.to_dict(), fp, indent=2)
        print(f"\n  Full result saved → result_{scanner.NAME}.json")