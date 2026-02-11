from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict


@dataclass(frozen=True)
class Request:
    request_id: str
    context: Dict[str, Any]
    policy: str  # policy rule string


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
