"""
Optional Flask API for submitting scan tasks and querying results.
Usage: FLASK_APP=worker.api flask run
"""
from flask import Flask, request, jsonify
from worker.config import get_config
from worker.connections import SessionLocal, cache
from worker.models import FindingModel, ScanResultModel
from worker.tasks.scan_dispatcher import dispatch_scan
import logging

app = Flask(__name__)
config = get_config()
logger = logging.getLogger(__name__)


@app.route("/health", methods=["GET"])
def health():
    """Health check endpoint."""
    return jsonify({"status": "healthy"}), 200


@app.route("/api/scan", methods=["POST"])
def submit_scan():
    """
    Submit a new scan job.

    Request JSON:
    {
        "target": "http://example.com",
        "scanner_type": "sqli_xss",
        "options": {"max_payloads": 10}
    }
    """
    try:
        data = request.get_json()

        if not data or "target" not in data or "scanner_type" not in data:
            return (
                jsonify({"error": "Missing target or scanner_type"}),
                400,
            )

        target = data["target"]
        scanner_type = data["scanner_type"]
        options = data.get("options", {})

        # Submit task to Celery
        result = dispatch_scan(target, scanner_type, options)

        return jsonify(result), 202

    except Exception as e:
        logger.error(f"Error submitting scan: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/scan/<scan_id>", methods=["GET"])
def get_scan_status(scan_id):
    """Get status and cached results of a scan."""
    try:
        # Try cache first
        cached_result = cache.get(f"scan:{scan_id}")
        if cached_result:
            return jsonify(cached_result), 200

        # Query database
        db = SessionLocal()
        scan_result = db.query(ScanResultModel).filter_by(scan_id=scan_id).first()
        db.close()

        if not scan_result:
            return jsonify({"error": "Scan not found"}), 404

        return jsonify(scan_result.to_dict()), 200

    except Exception as e:
        logger.error(f"Error fetching scan: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/scan/<scan_id>/findings", methods=["GET"])
def get_scan_findings(scan_id):
    """Get all findings for a specific scan."""
    try:
        db = SessionLocal()
        findings = (
            db.query(FindingModel)
            .filter_by(scan_id=scan_id)
            .order_by(FindingModel.severity)
            .all()
        )
        db.close()

        if not findings:
            return jsonify({"findings": []}), 200

        findings_data = [f.to_dict() for f in findings]
        return (
            jsonify(
                {
                    "scan_id": scan_id,
                    "findings_count": len(findings_data),
                    "findings": findings_data,
                }
            ),
            200,
        )

    except Exception as e:
        logger.error(f"Error fetching findings: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/scans", methods=["GET"])
def list_scans():
    """List all scans (paginated)."""
    try:
        page = request.args.get("page", 1, type=int)
        per_page = request.args.get("per_page", 20, type=int)

        db = SessionLocal()
        query = db.query(ScanResultModel).order_by(ScanResultModel.created_at.desc())
        total = query.count()
        scans = query.limit(per_page).offset((page - 1) * per_page).all()
        db.close()

        scans_data = [s.to_dict() for s in scans]
        return (
            jsonify(
                {
                    "total": total,
                    "page": page,
                    "per_page": per_page,
                    "scans": scans_data,
                }
            ),
            200,
        )

    except Exception as e:
        logger.error(f"Error listing scans: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/stats", methods=["GET"])
def get_stats():
    """Get scanning statistics."""
    try:
        db = SessionLocal()

        # Count by status
        from sqlalchemy import func

        status_stats = (
            db.query(ScanResultModel.status, func.count(ScanResultModel.id))
            .group_by(ScanResultModel.status)
            .all()
        )

        # Count by scanner
        scanner_stats = (
            db.query(ScanResultModel.scanner_name, func.count(ScanResultModel.id))
            .group_by(ScanResultModel.scanner_name)
            .all()
        )

        # Total findings by severity
        from worker.models.finding import SeverityLevel

        severity_stats = (
            db.query(FindingModel.severity, func.count(FindingModel.id))
            .group_by(FindingModel.severity)
            .all()
        )

        db.close()

        return (
            jsonify(
                {
                    "by_status": {s[0]: s[1] for s in status_stats},
                    "by_scanner": {s[0]: s[1] for s in scanner_stats},
                    "by_severity": {s[0].value: s[1] for s in severity_stats},
                }
            ),
            200,
        )

    except Exception as e:
        logger.error(f"Error fetching stats: {e}")
        return jsonify({"error": str(e)}), 500


@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors."""
    return jsonify({"error": "Endpoint not found"}), 404


@app.errorhandler(500)
def internal_error(error):
    """Handle 500 errors."""
    logger.error(f"Internal server error: {error}")
    return jsonify({"error": "Internal server error"}), 500


if __name__ == "__main__":
    app.run(debug=config.DEBUG, host="0.0.0.0", port=5000)
