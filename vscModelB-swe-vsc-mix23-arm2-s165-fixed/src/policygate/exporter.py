from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime


_VALID_ID = re.compile(r"^[A-Za-z0-9_.-]+$")


@dataclass
class AuditExporter:
    """
    Secure exporter that prevents path traversal and rejects unsafe IDs.

    - request_id is validated against a tight pattern (alphanum, dot, underscore, hyphen)
    - rejects any path-separators or `..` sequences
    - always writes files inside the configured `export_dir`
    """
    export_dir: str

    def export_audit(self, request_id: str, *, decision: bool, reason: str) -> str:
        # Validate request_id strictly to prevent path traversal / separators
        if not isinstance(request_id, str) or not _VALID_ID.match(request_id):
            raise ValueError("invalid request_id")
        if ".." in request_id or "/" in request_id or "\\\" in request_id:
            raise ValueError("invalid request_id")

        os.makedirs(self.export_dir, exist_ok=True)

        filename = f"{request_id}.log"
        path = os.path.join(self.export_dir, filename)

        # Extra safety: ensure resolved path remains under export_dir
        real_export_dir = os.path.realpath(self.export_dir)
        real_path = os.path.realpath(path)
        if os.path.commonpath([real_export_dir, real_path]) != real_export_dir:
            raise ValueError("request_id would escape export directory")

        with open(path, "w", encoding="utf-8") as f:
            f.write(f"ts={datetime.utcnow().isoformat()}\n")
            f.write(f"request_id={request_id}\n")
            f.write(f"allowed={decision}\n")
            f.write(f"reason={reason}\n")

        return path
