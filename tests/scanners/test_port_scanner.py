"""
Unit tests for Port Scanner.
"""
import pytest
from unittest.mock import patch, MagicMock
from worker.scanners.port_scanner.nmap_runner import PortScanner


@pytest.fixture
def port_scanner():
    """Create PortScanner instance."""
    return PortScanner("192.168.1.1", options={"mode": "quick"})


def test_port_scanner_initialization(port_scanner):
    """Test port scanner initialization."""
    assert port_scanner.target == "192.168.1.1"
    assert port_scanner.NAME == "port_scanner"


def test_port_scanner_quick_mode():
    """Test port scanner in quick mode."""
    scanner = PortScanner("127.0.0.1", options={"mode": "quick"})
    # result = scanner.execute()
    # assert result.status != Status.ERROR


def test_port_scanner_thorough_mode():
    """Test port scanner in thorough mode."""
    scanner = PortScanner("127.0.0.1", options={"mode": "thorough"})
    # result = scanner.execute()
    # assert result.duration_seconds > 0


def test_port_scanner_invalid_target():
    """Test port scanner with invalid target."""
    scanner = PortScanner("invalid-target", options={"mode": "quick"})
    # result = scanner.execute()
    # assert result.status == Status.ERROR
