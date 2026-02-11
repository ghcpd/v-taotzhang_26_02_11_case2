import os
import tempfile
import pytest
from pathlib import Path

from policygate.exporter import AuditExporter


def test_blocks_path_traversal(tmp_path):
    exporter = AuditExporter(str(tmp_path))
    with pytest.raises(ValueError):
        exporter.export_audit("../escape", decision=True, reason="r")


def test_allows_safe_ids_and_writes_file(tmp_path):
    exporter = AuditExporter(str(tmp_path))
    out = exporter.export_audit("request-123_ABC", decision=False, reason="no")
    assert Path(out).exists()
    content = Path(out).read_text()
    assert "request_id=request-123_ABC" in content
