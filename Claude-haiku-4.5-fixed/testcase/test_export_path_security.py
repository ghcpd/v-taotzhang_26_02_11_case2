import os
import pytest

from policygate.exporter import AuditExporter


def test_export_writes_inside_export_dir(tmp_path):
    exp = AuditExporter(export_dir=str(tmp_path / "exports"))
    p = exp.export_audit("REQ_001", decision=True, reason="ok")

    assert os.path.exists(p)
    assert os.path.commonpath([p, exp.export_dir]) == exp.export_dir


def test_export_rejects_path_traversal(tmp_path):
    exp = AuditExporter(export_dir=str(tmp_path / "exports"))
    with pytest.raises(ValueError):
        exp.export_audit("../escape", decision=False, reason="no")


def test_export_rejects_path_separators(tmp_path):
    exp = AuditExporter(export_dir=str(tmp_path / "exports"))
    with pytest.raises(ValueError):
        exp.export_audit("a/b", decision=False, reason="no")


def test_export_rejects_windows_separators(tmp_path):
    exp = AuditExporter(export_dir=str(tmp_path / "exports"))
    with pytest.raises(ValueError):
        exp.export_audit(r"a\b", decision=False, reason="no")
