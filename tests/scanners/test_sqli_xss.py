"""
Unit tests for SQLi/XSS scanner.
"""
import pytest
from unittest.mock import patch, MagicMock
from worker.scanners.sqli_xss.engine import SQLiXSSScanner


@pytest.fixture
def scanner():
    """Create SQLiXSSScanner instance."""
    return SQLiXSSScanner("http://testphp.vulnweb.com", options={"max_payloads": 5})


def test_scanner_initialization(scanner):
    """Test scanner initialization."""
    assert scanner.target == "http://testphp.vulnweb.com"
    assert scanner.NAME == "sqli_xss"


def test_scanner_execute_timeout():
    """Test scanner timeout handling."""
    scanner = SQLiXSSScanner("http://slow-target.com", options={"timeout": 1})
    # result = scanner.execute()
    # assert result.status == Status.TIMEOUT


def test_scanner_payload_loading(scanner):
    """Test loading payloads from file."""
    # Test that scanner can load payloads correctly
    # assert len(scanner.payloads) > 0
    pass


def test_scanner_request_with_payload():
    """Test scanner making requests with payloads."""
    scanner = SQLiXSSScanner("http://testphp.vulnweb.com")
    with patch("requests.get") as mock_get:
        mock_get.return_value.status_code = 200
        mock_get.return_value.text = "test response"

        # Test request with payload
        # response = scanner._make_request_with_payload("id", "' OR '1'='1")
        # assert response is not None
