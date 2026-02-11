from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


# Allow only a conservative set of characters for request IDs
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,255}$")


@dataclass
class AuditExporter:
    """
    Secure exporter that prevents path traversal.

    - Only allows safe request id characters (alphanumeric, dot, underscore, dash)
    - Uses Path.resolve to ensure the output file remains inside export_dir
    """
    export_dir: str

    def export_audit(self, request_id: str, *, decision: bool, reason: str) -> str:
        os.makedirs(self.export_dir, exist_ok=True)

        if not _SAFE_ID_RE.match(request_id):
            raise ValueError("Invalid request id")

        # Use the basename form to avoid accidental path components
        safe_name = Path(request_id).name
        out_path = Path(self.export_dir) / f"{safe_name}.log"

        # Resolve and ensure the file is inside export_dir
        try:
            resolved_export_dir = Path(self.export_dir).resolve()
            resolved_out_path = out_path.resolve()
        except Exception:
            # On some platforms resolution may fail if the parent doesn't exist; fall back
            resolved_export_dir = Path(self.export_dir).resolve()
            resolved_out_path = (resolved_export_dir / out_path.name).resolve()

        if str(resolved_out_path) != str(resolved_export_dir / resolved_out_path.name) and not str(resolved_out_path).startswith(str(resolved_export_dir) + os.sep):
            raise ValueError("Export would escape export directory")

        with open(resolved_out_path, "w", encoding="utf-8") as f:
            f.write(f"ts={datetime.utcnow().isoformat()}\n")
            f.write(f"request_id={request_id}\n")
            f.write(f"allowed={decision}\n")
            f.write(f"reason={reason}\n")

        return str(resolved_out_path)
