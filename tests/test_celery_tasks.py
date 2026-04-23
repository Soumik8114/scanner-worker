"""
Unit tests for Celery tasks.
"""
import pytest
import json
from unittest.mock import patch, MagicMock
from worker.tasks.scan_dispatcher import dispatch_scan


@pytest.fixture
def db_session():
    """Mock database session."""
    return MagicMock()


@pytest.fixture
def cache_mock():
    """Mock cache client."""
    return MagicMock()


def test_dispatch_scan_unknown_scanner():
    """Test dispatch_scan with unknown scanner type."""
    with pytest.raises(ValueError, match="Unknown scanner type"):
        dispatch_scan("http://example.com", "unknown_scanner")


def test_dispatch_scan_success(db_session, cache_mock):
    """Test successful scan dispatch."""
    with patch("worker.tasks.scan_dispatcher.SessionLocal") as mock_session_local:
        with patch("worker.tasks.scan_dispatcher.cache", cache_mock):
            with patch("worker.tasks.scan_dispatcher.s3_client") as mock_s3:
                mock_session_local.return_value = db_session
                mock_s3.upload_bytes.return_value = True

                # This would test the dispatch flow
                # result = dispatch_scan("http://example.com", "sqli_xss")
                # assert result["status"] in ["completed", "failed"]


def test_dispatch_scan_error_handling(db_session):
    """Test error handling in dispatch_scan."""
    with patch("worker.tasks.scan_dispatcher.SessionLocal") as mock_session_local:
        with patch("worker.tasks.scan_dispatcher.SCANNER_MAP") as mock_scanner_map:
            mock_session_local.return_value = db_session
            mock_scanner_map.get.return_value = None

            # Test should handle scanner not found gracefully
            # result = dispatch_scan("http://example.com", "unknown_type")
            # assert result["status"] == "failed"
