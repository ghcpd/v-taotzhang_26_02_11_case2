from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Any, Dict


class _EvalVisitor(ast.NodeVisitor):
    """Validate AST nodes for a safe expression language.

    Allowed nodes: Expression, BoolOp, BinOp (limited), Compare, Name, Constant,
    List, Tuple, UnaryOp(not), and the comparison/operators: in, not in,
    And, Or, Eq, NotEq, Lt, LtE, Gt, GtE.

    Any Call, Attribute, Subscript, Lambda, or other complex node will raise
    ValueError.
    """

    ALLOWED_NODES = (
        ast.Expression,
        ast.BoolOp,
        ast.BinOp,
        ast.UnaryOp,
        ast.Compare,
        ast.Name,
        ast.Load,
        ast.Constant,
        ast.List,
        ast.Tuple,
    )

    ALLOWED_BINOPS = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Mod)
    ALLOWED_BOOLOPS = (ast.And, ast.Or)
    ALLOWED_UNARYOPS = (ast.Not, ast.USub)
    ALLOWED_CMPOPS = (
        ast.Eq,
        ast.NotEq,
        ast.Lt,
        ast.LtE,
        ast.Gt,
        ast.GtE,
        ast.In,
        ast.NotIn,
    )

    def generic_visit(self, node):
        if not isinstance(node, self.ALLOWED_NODES):
            raise ValueError(f"disallowed expression element: {node.__class__.__name__}")
        super().generic_visit(node)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:  # type: ignore[override]
        if not isinstance(node.op, self.ALLOWED_BOOLOPS):
            raise ValueError("disallowed boolean operator")
        for v in node.values:
            self.visit(v)

    def visit_BinOp(self, node: ast.BinOp) -> None:  # type: ignore[override]
        if not isinstance(node.op, self.ALLOWED_BINOPS):
            raise ValueError("disallowed binary operator")
        self.visit(node.left)
        self.visit(node.right)

    def visit_UnaryOp(self, node: ast.UnaryOp) -> None:  # type: ignore[override]
        if not isinstance(node.op, self.ALLOWED_UNARYOPS):
            raise ValueError("disallowed unary operator")
        self.visit(node.operand)

    def visit_Compare(self, node: ast.Compare) -> None:  # type: ignore[override]
        for op in node.ops:
            if not isinstance(op, self.ALLOWED_CMPOPS):
                raise ValueError("disallowed comparison operator")
        self.visit(node.left)
        for c in node.comparators:
            self.visit(c)

    def visit_Name(self, node: ast.Name) -> None:  # type: ignore[override]
        # names are validated at evaluation time (must come from provided context)
        if not isinstance(node.ctx, ast.Load):
            raise ValueError("invalid name context")


@dataclass
class PolicyEngine:
    """
    Secure expression evaluator for policy strings.

    - Only evaluates Python expressions (no statements).
    - Uses AST validation to forbid function calls, attribute access, subscripts, etc.
    - Supports boolean logic, comparisons, membership (in / not in) and simple
      arithmetic on literals/context values.
    - Raises ValueError for any disallowed constructs.
    """

    def evaluate(self, policy: str, context: Dict[str, Any]) -> bool:
        try:
            node = ast.parse(policy, mode="eval")
        except SyntaxError as exc:
            raise ValueError("invalid policy expression") from exc

        # Validate allowed nodes only
        _EvalVisitor().visit(node)

        # Safe evaluator - recursively evaluate AST nodes using provided context
        def _eval(n: ast.AST):
            if isinstance(n, ast.Expression):
                return _eval(n.body)
            if isinstance(n, ast.Constant):
                return n.value
            if isinstance(n, ast.Name):
                if n.id in context:
                    return context[n.id]
                # allow True/False/None literals as names (rare), though they
                # are usually Constants in Python 3.8+; still be explicit.
                if n.id in ("True", "False", "None"):
                    return eval(n.id)
                raise ValueError(f"unknown name: {n.id}")
            if isinstance(n, ast.BoolOp):
                values = [_eval(v) for v in n.values]
                if isinstance(n.op, ast.And):
                    result = True
                    for v in values:
                        result = result and bool(v)
                        if not result:
                            break
                    return result
                if isinstance(n.op, ast.Or):
                    result = False
                    for v in values:
                        result = result or bool(v)
                        if result:
                            break
                    return result
            if isinstance(n, ast.UnaryOp):
                val = _eval(n.operand)
                if isinstance(n.op, ast.Not):
                    return not bool(val)
                if isinstance(n.op, ast.USub):
                    return -val
            if isinstance(n, ast.BinOp):
                left = _eval(n.left)
                right = _eval(n.right)
                if isinstance(n.op, ast.Add):
                    return left + right
                if isinstance(n.op, ast.Sub):
                    return left - right
                if isinstance(n.op, ast.Mult):
                    return left * right
                if isinstance(n.op, ast.Div):
                    return left / right
                if isinstance(n.op, ast.Mod):
                    return left % right
            if isinstance(n, ast.Compare):
                left = _eval(n.left)
                for op, comp in zip(n.ops, n.comparators):
                    right = _eval(comp)
                    if isinstance(op, ast.Eq):
                        ok = left == right
                    elif isinstance(op, ast.NotEq):
                        ok = left != right
                    elif isinstance(op, ast.Lt):
                        ok = left < right
                    elif isinstance(op, ast.LtE):
                        ok = left <= right
                    elif isinstance(op, ast.Gt):
                        ok = left > right
                    elif isinstance(op, ast.GtE):
                        ok = left >= right
                    elif isinstance(op, ast.In):
                        ok = left in right
                    elif isinstance(op, ast.NotIn):
                        ok = left not in right
                    else:
                        raise ValueError("unsupported comparison")
                    if not ok:
                        return False
                    left = right
                return True
            if isinstance(n, (ast.List, ast.Tuple)):
                return [_eval(e) for e in n.elts]

            # Any other node type should have been rejected by the validator;
            # treat as error if we somehow reach here.
            raise ValueError(f"unsupported expression element: {n.__class__.__name__}")

        result = _eval(node)
        return bool(result)
