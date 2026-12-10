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


def shareable_summary(result):
    """Project local diagnostics onto a fixed, minimal status-only schema."""
    if type(result) is not dict:
        result = {}

    def flags(section, names):
        source = result.get(section, {})
        if type(source) is not dict:
            source = {}
        return {
            name: source.get(name) if type(source.get(name)) is bool else None
            for name in names
        }

    return {
        "schema_version": 2,
        "ok": result.get("ok") if type(result.get("ok")) is bool else None,
        "python": flags("python", ("supported",)),
        "environment": flags("environment", ("termux", "venv")),
        "headless_rendering": flags("headless_rendering", ("configured", "available", "optional")),
        "filesystem": flags("filesystem", ("cwd_writable", "database_parent_writable", "database_path_ready")),
        "playwright_browsers": flags("playwright_browsers", ("chromium", "firefox", "webkit")),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("en", "pt", "es", "ru"), default="en",
                        help="text report language (default: en)")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("-j", "--json", action="store_true",
                        help="emit full local JSON (may contain sensitive paths)")
    output.add_argument("--shareable-json", action="store_true",
                        help="emit a reduced status-only JSON report")
    args = parser.parse_args(argv)

    if args.shareable_json:
        try:
            from raveneye_pkg.doctor import run_doctor

            result = run_doctor()
        except Exception:
            # Do not include exception text or traceback in reduced evidence.
            result = None
        report = shareable_summary(result)
        print(json.dumps(report, ensure_ascii=True, indent=2, allow_nan=False))
        return 0 if report["ok"] is True else 1

    from raveneye_pkg.doctor import render_doctor, run_doctor

    result = run_doctor()
    if args.json:
        print(json.dumps(result, ensure_ascii=True, indent=2, allow_nan=False))
    else:
        print(render_doctor(result, language=args.language))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
