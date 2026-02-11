from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict

from .exporter import AuditExporter
from .models import Decision, Request
from .policy_engine import PolicyEngine


@dataclass
class PolicyGateService:
    engine: PolicyEngine
    exporter: AuditExporter

    def decide(self, request_id: str, context: Dict[str, Any], policy: str) -> Decision:
        req = Request(request_id=request_id, context=context, policy=policy)

        allowed = self.engine.evaluate(req.policy, req.context)
        reason = "allowed" if allowed else "denied"

        return Decision(allowed=allowed, reason=reason)

    def export_decision(self, request_id: str, decision: Decision) -> str:
        return self.exporter.export_audit(
            request_id,
            decision=decision.allowed,
            reason=decision.reason,
        )
