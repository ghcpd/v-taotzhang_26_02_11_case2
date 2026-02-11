from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Any, Dict


ALLOWED_AST_NODES = {
    ast.Expression,
    ast.BoolOp,
    ast.BinOp,
    ast.UnaryOp,
    ast.Compare,
    ast.Name,
    ast.Load,
    ast.And,
    ast.Or,
    ast.Not,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
    ast.Is,
    ast.IsNot,
    ast.Constant,
    ast.List,
    ast.Tuple,
    ast.Set,
    ast.Subscript,
    ast.Index,
    ast.Slice,
}


class UnsafeExpressionError(ValueError):
    pass


def _validate_node(node: ast.AST, names: set[str]) -> None:
    """Recursively validate AST nodes to ensure only allowed constructs are present.

    Rules:
    - No function calls
    - No attribute access
    - Names must be present in the provided context
    - Only simple literal containers (list/tuple/set) are allowed
    """
    if type(node) not in ALLOWED_AST_NODES:
        raise UnsafeExpressionError(f"Disallowed expression: {type(node).__name__}")

    # Specific checks
    if isinstance(node, ast.Name):
        if node.id not in names:
            # disallow access to any names not in provided context
            raise UnsafeExpressionError(f"Unknown name: {node.id}")
    elif isinstance(node, ast.Call):
        # explicit check to be defensive (ast.Call not in allowed set)
        raise UnsafeExpressionError("Function calls are not allowed")
    elif isinstance(node, ast.Attribute):
        raise UnsafeExpressionError("Attribute access is not allowed")

    # Recurse into children
    for child in ast.iter_child_nodes(node):
        _validate_node(child, names)


@dataclass
class PolicyEngine:
    """
    Fixed PolicyEngine using a safe AST evaluator.

    Supported language (subset):
      - boolean ops: and, or, not
      - comparisons: ==, !=, <, <=, >, >=, in, not in, is
      - literals: strings, numbers, booleans, lists/tuples/sets
      - variable names: only keys provided by context

    Disallowed:
      - function calls
      - attribute access
      - assignment statements
    """

    def evaluate(self, policy: str, context: Dict[str, Any]) -> bool:
        try:
            parsed = ast.parse(policy, mode="eval")
        except SyntaxError as exc:
            raise ValueError("Invalid policy expression") from exc

        # Validate AST nodes
        _validate_node(parsed, set(context.keys()))

        # Evaluate in a restricted environment (no builtins)
        try:
            compiled = compile(parsed, "<policy>", mode="eval")
            result = eval(compiled, {"__builtins__": {}}, dict(context))
        except UnsafeExpressionError:
            # bubble up our own safety errors as ValueError for tests
            raise ValueError("Unsafe expression")
        except Exception as exc:
            # other runtime errors (e.g. type errors) are reported as ValueError
            raise ValueError("Error evaluating expression") from exc

        if not isinstance(result, bool):
            raise ValueError("Policy expression must evaluate to a boolean")

        return result
