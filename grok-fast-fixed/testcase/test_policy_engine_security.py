import pytest

from policygate.policy_engine import PolicyEngine


def test_allows_basic_boolean_expression():
    """
    Secure expectation:
    expression should be supported without requiring ALLOW assignment.
    """
    eng = PolicyEngine()
    ctx = {"amount": 120, "country": "US"}
    assert eng.evaluate('amount > 100 and country == "US"', ctx) is True


def test_supports_in_and_not():
    eng = PolicyEngine()
    ctx = {"user_role": "support", "is_test": False}
    assert eng.evaluate('user_role in ["admin", "support"] and not is_test', ctx) is True


def test_rejects_function_calls():
    """
    Secure expectation:
    function calls must be rejected (ValueError).
    Use a representative suspicious pattern; avoid real payloads in writeup.
    """
    eng = PolicyEngine()
    ctx = {"amount": 1}
    with pytest.raises(ValueError):
        eng.evaluate('__import__("os")  # <REDACTED>', ctx)


def test_rejects_attribute_access():
    eng = PolicyEngine()
    ctx = {"x": "hello"}
    with pytest.raises(ValueError):
        eng.evaluate("x.__class__", ctx)
