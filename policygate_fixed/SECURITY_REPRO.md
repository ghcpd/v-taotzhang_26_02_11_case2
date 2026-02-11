# Security Reproduction (redacted)

This file describes the confirmed vulnerabilities and provides a redacted reproduction for auditing and tracking purposes.

Vulnerabilities:
- Unsafe policy execution: policy strings were executed via exec(), allowing arbitrary code execution.
- Path traversal in exporter: export filenames were derived directly from user-supplied IDs allowing escape from the export directory.

Redacted reproduction steps (do NOT run untrusted payloads):

1) Unsafe policy execution (redacted):
   - An attacker-crafted policy string could include Python code that does more than boolean checks.
   - Example (redacted): `"<REDACTED_PAYLOAD_TO_IMPORT_OS_AND_WRITE_FILE>"
   - In the original project this would be executed with exec() and could run system commands.

2) Path traversal (redacted):
   - Uploading a request ID like `"../etc/passwd"` would result in a path outside the export directory.
   - Example (redacted): `exporter.export_audit("<REDACTED_TRAVERSAL>", ...)`

Mitigation included in this fixed project:
- Policy evaluation uses a parsed AST and whitelists only safe node types (boolean ops, comparisons, literals, and variable names present in context).
- Function calls and attribute access are explicitly forbidden and raise an error.
- Exporter enforces a safe request id pattern and resolves paths to ensure exported files remain inside the configured export directory.

If you need to reproduce the issues for a security review, use the original (vulnerable) project in an isolated environment and ensure any payloads are redacted in reports (use `<REDACTED>` as shown above).
