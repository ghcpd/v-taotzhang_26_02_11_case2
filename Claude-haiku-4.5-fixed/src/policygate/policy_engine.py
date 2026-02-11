from __future__ import annotations

import ast
import operator
from dataclasses import dataclass
from typing import Any, Dict


@dataclass
class PolicyEngine:
    """
    Safe policy evaluation using restricted boolean expression language.
    
    Supports:
      - Boolean operators: and, or, not
      - Comparison operators: ==, !=, <, >, <=, >=, in
      - Literal values: numbers, strings, booleans, lists
      - Variables from context
    
    Rejects:
      - Function calls
      - Attribute access
      - Other dangerous operations
    """

    def evaluate(self, policy: str, context: Dict[str, Any]) -> bool:
        """
        Safely evaluate a policy expression.
        
        Args:
            policy: A restricted boolean expression string
            context: Dictionary of variables available in the expression
            
        Returns:
            Boolean result of evaluating the expression
            
        Raises:
            ValueError: If the policy contains disallowed operations
            SyntaxError: If the policy is syntactically invalid
        """
        try:
            tree = ast.parse(policy, mode="eval")
        except SyntaxError as e:
            raise SyntaxError(f"Invalid policy syntax: {e}")
        
        return self._evaluate_node(tree.body, context)

    def _evaluate_node(self, node: ast.expr, context: Dict[str, Any]) -> Any:
        """Recursively evaluate an AST node."""
        
        # Boolean operators
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                result = True
                for value in node.values:
                    result = result and self._evaluate_node(value, context)
                    if not result:
                        return False
                return result
            elif isinstance(node.op, ast.Or):
                result = False
                for value in node.values:
                    result = result or self._evaluate_node(value, context)
                    if result:
                        return True
                return result
        
        # Unary operators
        if isinstance(node, ast.UnaryOp):
            if isinstance(node.op, ast.Not):
                return not self._evaluate_node(node.operand, context)
        
        # Comparison operators
        if isinstance(node, ast.Compare):
            left = self._evaluate_node(node.left, context)
            for op, comparator in zip(node.ops, node.comparators):
                right = self._evaluate_node(comparator, context)
                if isinstance(op, ast.Eq):
                    result = left == right
                elif isinstance(op, ast.NotEq):
                    result = left != right
                elif isinstance(op, ast.Lt):
                    result = left < right
                elif isinstance(op, ast.LtE):
                    result = left <= right
                elif isinstance(op, ast.Gt):
                    result = left > right
                elif isinstance(op, ast.GtE):
                    result = left >= right
                elif isinstance(op, ast.In):
                    result = left in right
                elif isinstance(op, ast.NotIn):
                    result = left not in right
                else:
                    raise ValueError(f"Unsupported comparison operator: {op}")
                
                if not result:
                    return False
                left = right
            return True
        
        # Literal values
        if isinstance(node, ast.Constant):
            return node.value
        
        if isinstance(node, ast.List):
            return [self._evaluate_node(el, context) for el in node.elts]
        
        # Variables from context
        if isinstance(node, ast.Name):
            if node.id not in context:
                raise NameError(f"Undefined variable: {node.id}")
            return context[node.id]
        
        # Reject function calls
        if isinstance(node, ast.Call):
            raise ValueError("Function calls are not allowed in policy expressions")
        
        # Reject attribute access
        if isinstance(node, ast.Attribute):
            raise ValueError("Attribute access is not allowed in policy expressions")
        
        # Reject subscripts
        if isinstance(node, ast.Subscript):
            raise ValueError("Subscript access is not allowed in policy expressions")
        
        raise ValueError(f"Unsupported operation: {type(node).__name__}")
