from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict


@dataclass
class Request:
    request_id: str
    context: Dict[str, Any]


@dataclass
class Decision:
    allowed: bool
    reason: str
