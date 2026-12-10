"""CLI for baysoz-k8swire.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from typing import Any

import argparse
import sys
from pathlib import Path

from . import __author__, __email__, __version__
from .analyzer import analyze
from .loader import load_path
from .report import render_json, render_sarif, render_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="baysoz-k8swire",
        description=(
            "Offline Kubernetes manifest cross-reference integrity oracle. "
            "Detects dangling Service/ConfigMap/Secret/PVC/ServiceAccount references, "
            "selector mismatches, and RBAC wiring gaps before deployment. "
            f"Built by {__author__} <{__email__}>."
        ),
        epilog=(
            f"Examples:\n"
            f"  baysoz-k8swire scan ./manifests\n"
            f"  baysoz-k8swire scan ./manifests --format sarif --output results.sarif\n"
            f"  baysoz-k8swire scan ./manifests --fail-on warning\n\n"
            f"Baysöz Labs <{__email__}> | https://github.com/yazilimbaysoz-svg/baysoz-k8swire"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"baysoz-k8swire {__version__} (Baysöz Labs <{__email__}>)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="Scan Kubernetes YAML manifests for cross-reference integrity issues.",
        description=(
            "Scan a file or directory of Kubernetes manifests and report missing references, "
            "selector mismatches, and RBAC wiring gaps. Built by Baysöz Labs."
        ),
    )
    scan.add_argument("path", help="Manifest file or directory to scan (YAML/YML).")
    scan.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text).",
    )
    scan.add_argument(
        "--output",
        "-o",
        help="Write report to file instead of stdout.",
    )
    scan.add_argument(
        "--fail-on",
        choices=["error", "warning", "never"],
        default="error",
        help="Exit non-zero when findings at this severity or higher exist (default: error).",
    )
    return parser


def _should_fail(findings: list[Any], fail_on: str) -> bool:
    if fail_on == "never":
        return False
    if fail_on == "error":
        return any(f.severity == "error" for f in findings)
    if fail_on == "warning":
        return any(f.severity in ("error", "warning") for f in findings)
    return False


def cmd_scan(args: argparse.Namespace) -> int:
    path = Path(args.path)
    try:
        inventory = load_path(path)
    except FileNotFoundError as exc:
        print(f"baysoz-k8swire: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        print(f"baysoz-k8swire: failed to load manifests: {exc}", file=sys.stderr)
        return 2

    findings = analyze(inventory)
    if args.format == "json":
        output = render_json(findings, inventory)
    elif args.format == "sarif":
        output = render_sarif(findings, inventory)
    else:
        output = render_text(findings, inventory)

    if args.output:
        out_path = Path(args.output)
        out_path.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)

    return 1 if _should_fail(findings, args.fail_on) else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
