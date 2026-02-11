#!/usr/bin/env python3
"""
One-click test script for the Policy Gate Service.
"""

import subprocess
import sys

def main():
    print("Running tests for Policy Gate Service...")
    result = subprocess.run([sys.executable, "-m", "pytest", "testcase/", "-v"], cwd=".")
    sys.exit(result.returncode)

if __name__ == "__main__":
    main()