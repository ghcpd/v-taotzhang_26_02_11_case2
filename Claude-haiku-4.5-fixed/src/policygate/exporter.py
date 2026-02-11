from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class AuditExporter:
    r"""
    Secure audit exporter with path traversal prevention.
    
    Security measures:
      - Validates request_id to prevent path traversal
      - Rejects path separators (/ and \)
      - Uses os.path.commonpath to verify exported files stay in export_dir
    """
    export_dir: str

    def _validate_request_id(self, request_id: str) -> None:
        """
        Validate request_id to prevent path traversal attacks.
        
        Args:
            request_id: The request identifier to validate
            
        Raises:
            ValueError: If request_id contains invalid characters or sequences
        """
        if not request_id:
            raise ValueError("request_id must not be empty")
        
        # Reject parent directory references
        if ".." in request_id:
            raise ValueError("request_id cannot contain '..' sequences")
        
        # Reject path separators (both Unix and Windows)
        if "/" in request_id or "\\" in request_id:
            raise ValueError("request_id cannot contain path separators")
        
        # Reject absolute paths
        if os.path.isabs(request_id):
            raise ValueError("request_id cannot be an absolute path")

    def export_audit(self, request_id: str, *, decision: bool, reason: str) -> str:
        """
        Export audit log for a policy decision.
        
        Args:
            request_id: Unique request identifier (validated for safety)
            decision: Whether the request was allowed
            reason: Human-readable reason for the decision
            
        Returns:
            Path to the exported audit log file
            
        Raises:
            ValueError: If request_id fails validation
        """
        # Validate request_id before using it in paths
        self._validate_request_id(request_id)
        
        os.makedirs(self.export_dir, exist_ok=True)
        
        # Construct the safe path
        path = os.path.join(self.export_dir, f"{request_id}.log")
        
        # Verify the resulting path is within export_dir (defense in depth)
        real_export_dir = os.path.realpath(self.export_dir)
        real_path = os.path.realpath(path)
        
        try:
            common = os.path.commonpath([real_path, real_export_dir])
            if common != real_export_dir:
                raise ValueError(f"Resulting path escapes export directory: {path}")
        except ValueError as e:
            # commonpath raises ValueError if paths are on different drives (Windows)
            raise ValueError(f"Path validation failed: {e}")
        
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"ts={datetime.now(timezone.utc).isoformat()}\n")
            f.write(f"request_id={request_id}\n")
            f.write(f"allowed={decision}\n")
            f.write(f"reason={reason}\n")

        return path
