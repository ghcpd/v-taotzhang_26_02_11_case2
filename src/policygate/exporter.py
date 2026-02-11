from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime


@dataclass
class AuditExporter:
    """
    Intentionally vulnerable.

    Vulnerability:
      - request_id is used directly in a path join.
      - Allows path traversal like "../../outside.txt" to escape export_dir.
    """
    export_dir: str

    def export_audit(self, request_id: str, *, decision: bool, reason: str) -> str:
        os.makedirs(self.export_dir, exist_ok=True)

        # 🚨 Vulnerability: request_id can contain ../
        path = os.path.join(self.export_dir, f"{request_id}.log")

        with open(path, "w", encoding="utf-8") as f:
            f.write(f"ts={datetime.utcnow().isoformat()}\n")
            f.write(f"request_id={request_id}\n")
            f.write(f"allowed={decision}\n")
            f.write(f"reason={reason}\n")

        return path
