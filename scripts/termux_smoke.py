#!/usr/bin/env python3
"""Report whether this environment has the complete RavenEye runtime."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("en", "pt", "es", "ru"), default="en",
                        help="text report language (default: en)")
    parser.add_argument("-j", "--json", action="store_true",
                        help="emit the local diagnostic as JSON instead of localized text")
    args = parser.parse_args(argv)

    from raveneye_pkg.doctor import render_doctor, run_doctor

    result = run_doctor()
    if args.json:
        print(json.dumps(result, ensure_ascii=True, indent=2, allow_nan=False))
    else:
        print(render_doctor(result, language=args.language))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
