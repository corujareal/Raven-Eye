#!/usr/bin/env python3
"""Report whether this environment has the complete RavenEye runtime."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("en", "pt", "es", "ru"), default="en")
    args = parser.parse_args(argv)

    from raveneye_pkg.doctor import render_doctor, run_doctor

    result = run_doctor()
    print(render_doctor(result, language=args.language))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
