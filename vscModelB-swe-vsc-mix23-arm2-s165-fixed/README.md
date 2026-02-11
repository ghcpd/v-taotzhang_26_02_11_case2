# policygate — secure fork

This is a security-fixed copy of the original `policygate` demo project.

What was fixed
- Replaced unsafe exec-based policy evaluation with a safe AST-based evaluator.
- Export filenames are validated to prevent path traversal and separator injection.

Run the tests
- Windows PowerShell: `.


- Or: `python -m pytest testcase -q`un-tests.ps1`