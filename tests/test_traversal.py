# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from conftest import build_parts, hits


def test_parent_directory(detector):
    assert "traversal-dot-dot" in hits(detector, build_parts(path="/files", query="file=../../../../etc/passwd"))


def test_encoded_parent_directory(detector):
    assert "traversal-dot-dot" in hits(detector, build_parts(path="/files", query="file=%2e%2e%2f%2e%2e%2fetc%2fpasswd"))


def test_backslash_traversal(detector):
    assert "traversal-dot-dot" in hits(detector, build_parts(path="/files", query="file=..\\..\\windows\\win.ini"))


def test_unix_target(detector):
    assert "traversal-unix-target" in hits(detector, build_parts(path="/read", query="file=/etc/passwd"))


def test_windows_target(detector):
    assert "traversal-windows-target" in hits(detector, build_parts(path="/read", query="file=C:\\windows\\win.ini"))


def test_stream_wrapper(detector):
    assert "traversal-stream-wrapper" in hits(detector, build_parts(path="/read", query="file=php://filter/convert.base64-encode/resource=index.php"))


def test_include_parameter(detector):
    assert "traversal-include-parameter" in hits(detector, build_parts(path="/index.php", query="include=../config.php"))


def test_absolute_read(detector):
    assert "traversal-absolute-read" in hits(detector, build_parts(path="/read", query="file=/var/www/config"))


def test_traversal_in_path(detector):
    assert "traversal-dot-dot" in hits(detector, build_parts(path="/static/../../etc/passwd"))


def test_benign_dotted_filename(detector):
    assert hits(detector, build_parts(path="/files", query="file=report.final.pdf")) == set()
