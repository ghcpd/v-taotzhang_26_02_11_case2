from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict


@dataclass
class PolicyEngine:
    """
    Intentionally vulnerable / incorrect.

    Vulnerability:
      - Executes untrusted policy string with exec().
      - A malicious policy could execute arbitrary code.

    Also incorrect behavior:
      - "policy" is expected to be an expression, but we exec it as statements.
      - Unless the policy sets ALLOW=True explicitly, this engine returns False.
      - This makes all "secure expected behavior" tests fail in the base version.
    """

    def evaluate(self, policy: str, context: Dict[str, Any]) -> bool:
        env: Dict[str, Any] = {"__builtins__": __builtins__}
        env.update(context)

        # 🚨 Vulnerability: untrusted string executed as code
        try:
            exec(policy, env, env)
        except Exception:
            # swallow errors (bad practice), return deny
            return False

        return bool(env.get("ALLOW", False))
