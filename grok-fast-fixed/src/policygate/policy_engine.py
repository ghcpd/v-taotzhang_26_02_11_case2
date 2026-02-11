from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Any, Dict


@dataclass
class PolicyEngine:
    """
    Secure policy engine that safely evaluates boolean expressions.
    """

    def evaluate(self, policy: str, context: Dict[str, Any]) -> bool:
        try:
            # Parse the policy as an expression
            tree = ast.parse(policy, mode='eval')
            # Check for safe nodes
            self._check_safe_ast(tree)
            # Evaluate with restricted environment
            env = self._create_safe_env(context)
            return bool(eval(compile(tree, '<string>', 'eval'), env))
        except (SyntaxError, ValueError, TypeError):
            return False

    def _check_safe_ast(self, node: ast.AST) -> None:
        """Check that the AST contains only safe nodes."""
        allowed_nodes = (
            ast.Expression, ast.BoolOp, ast.Compare, ast.Name, ast.Num, ast.Str, ast.Bytes,
            ast.List, ast.Tuple, ast.Dict, ast.Set, ast.Constant, ast.NameConstant,
            ast.UnaryOp, ast.UAdd, ast.USub, ast.Not, ast.BinOp, ast.Add, ast.Sub,
            ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow, ast.LShift, ast.RShift,
            ast.BitOr, ast.BitXor, ast.BitAnd, ast.MatMult, ast.Subscript, ast.Index,
            ast.Slice, ast.ExtSlice, ast.Load, ast.And, ast.Or, ast.Eq, ast.NotEq,
            ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.Is, ast.IsNot, ast.In, ast.NotIn
        )
        for child in ast.walk(node):
            if not isinstance(child, allowed_nodes):
                raise ValueError(f"Unsafe AST node: {type(child).__name__}")

    def _create_safe_env(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """Create a safe environment with context variables."""
        # Only allow built-ins that are safe
        safe_builtins = {
            'True': True,
            'False': False,
            'None': None,
            'abs': abs,
            'all': all,
            'any': any,
            'bool': bool,
            'dict': dict,
            'enumerate': enumerate,
            'filter': filter,
            'float': float,
            'int': int,
            'len': len,
            'list': list,
            'map': map,
            'max': max,
            'min': min,
            'range': range,
            'round': round,
            'set': set,
            'sorted': sorted,
            'str': str,
            'sum': sum,
            'tuple': tuple,
            'type': type,
            'zip': zip,
        }
        env = {'__builtins__': safe_builtins}
        env.update(context)
        return env
