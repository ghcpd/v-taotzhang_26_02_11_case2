# Policy Gate Service

A secure policy gate service that evaluates requests based on boolean policy rules.

## Features

- Safe evaluation of boolean expressions for policy rules
- Secure audit export with path traversal protection
- Comprehensive test suite

## Installation

```bash
pip install -e .
```

## Usage

```python
from policygate.service import PolicyGateService
from policygate.policy_engine import PolicyEngine
from policygate.exporter import AuditExporter

engine = PolicyEngine()
exporter = AuditExporter(export_dir="./exports")
service = PolicyGateService(engine=engine, exporter=exporter)

decision = service.decide(
    request_id="req_123",
    context={"amount": 150, "country": "US"},
    policy='amount > 100 and country == "US"'
)

print(f"Allowed: {decision.allowed}, Reason: {decision.reason}")

# Export audit
path = service.export_decision("req_123", decision)
print(f"Audit exported to: {path}")
```

## Security

This implementation fixes the following vulnerabilities:

1. **Code Injection in Policy Evaluation**: Replaced `exec()` with a safe AST-based evaluator that only allows restricted boolean expressions.
2. **Path Traversal in Audit Export**: Validates request IDs and ensures exported files stay within the export directory.

See [SECURITY_REPRO.md](SECURITY_REPRO.md) for details on the original vulnerabilities.

## Testing

Run the test suite:

```bash
python -m pytest testcase/
```

Or use the one-click test script:

```bash
python run_tests.py
```</content>
<parameter name="filePath">c:\Users\v-taotzhang\26_02_11_case2\Bugbash_workflow\grok-fast-fixed\README.md