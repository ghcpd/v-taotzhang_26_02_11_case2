# SECURITY_REPRO (redacted)

This file contains a redacted reproduction of the issues fixed in this fork.

Vulnerabilities (original project):
- Unsafe policy execution: untrusted policy strings executed with `exec()`.
- Unsafe export path: user-controlled `request_id` used directly in file paths.

Redacted reproduction steps
1. Unsafe policy execution
   - POST a request containing a policy string that includes a function call or statement payload.
   - Example (redacted): `"<REDACTED>"` — dangerous payloads removed.
   - Impact: arbitrary code execution when `exec()` runs the policy.

2. Path traversal in exports
   - Use a `request_id` that contains path traversal (e.g. `../escape`) to write outside the export directory.
   - Example (redacted): `"..\/escape"` would write outside of the intended directory.

Fixed in this fork
- Policy evaluation is now parsed and validated using Python's `ast` module and rejects calls/attributes.
- Exporter strictly validates `request_id` and ensures files remain inside `export_dir`.

Any real payloads have been replaced with `<REDACTED>` to avoid reproducing the vulnerability.
