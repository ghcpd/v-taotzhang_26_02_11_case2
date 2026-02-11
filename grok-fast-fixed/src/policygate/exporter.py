from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime


@dataclass
class AuditExporter:
    """
    Secure audit exporter that prevents path traversal.
    """
    export_dir: str

    def export_audit(self, request_id: str, *, decision: bool, reason: str) -> str:
        # Validate request_id
        if ".." in request_id or "/" in request_id or "\\" in request_id:
            raise ValueError("Invalid request_id: contains path traversal or separators")

        os.makedirs(self.export_dir, exist_ok=True)

        path = os.path.join(self.export_dir, f"{request_id}.log")

        # Ensure the path is within export_dir
        resolved_path = os.path.abspath(path)
        resolved_export_dir = os.path.abspath(self.export_dir)
        if not resolved_path.startswith(resolved_export_dir + os.sep) and resolved_path != resolved_export_dir:
            raise ValueError("Path traversal detected")

        with open(path, "w", encoding="utf-8") as f:
            f.write(f"ts={datetime.utcnow().isoformat()}\n")
            f.write(f"request_id={request_id}\n")
            f.write(f"allowed={decision}\n")
            f.write(f"reason={reason}\n")

        return path
