# PolicyGate - Fixed Version

This fork fixes two security issues in the original project:

1. Unsafe policy execution using exec() — replaced with a safe AST-based evaluator that supports a restricted boolean expression language.
2. Path traversal in audit export — request IDs are now validated and the exporter ensures files remain inside the configured export directory.

Quickstart (Windows PowerShell):

- Run tests:
  .\run_tests.ps1

Design notes:
- Policy language supports boolean expressions, comparisons, membership (in / not in), and simple literals. Function calls and attribute access are disallowed.
- Exporter allows only alphanumeric, dot, underscore and dash characters in request IDs.

See `SECURITY_REPRO.md` for the redacted reproduction and mitigation details.
