"""
Usage:
    python demo.py                          # audit VulnerableVault.sol
    python demo.py --contract ComboVault.sol
    python demo.py --contract FlashGovernance.sol
    python demo.py --all                    # audit all .sol files in sequence
    python demo.py --json                   # JSON output
    python demo.py --list                   # list available contracts
"""

import sys
import os

# Ensure project root is always on the path regardless of how this is invoked
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_ROOT)

from cli.audit import main

if __name__ == "__main__":
    # Handle --all flag before passing to cli.audit
    if "--all" in sys.argv:
        sys.argv.remove("--all")
        from cli.audit import _list_demo_contracts, print_report
        from agents.orchestrator import run_audit

        contracts = _list_demo_contracts()
        if not contracts:
            print("No .sol files found in project root.")
            sys.exit(1)

        print(f"\nAuditing {len(contracts)} contract(s) in sequence...\n")
        for path in contracts:
            with open(path, encoding="utf-8") as f:
                source = f.read()
            name   = os.path.basename(path).replace(".sol", "")
            report = run_audit(source, name)
            print_report(report)
            print(f"\n{'='*70}\n")
    else:
        main()
