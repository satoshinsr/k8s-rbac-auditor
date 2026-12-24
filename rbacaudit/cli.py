"""Audit RBAC and service account tokens, from files or from a cluster.

Exit codes: 0 nothing at or above the limit, 1 something was found, 2 the input or kubectl was unusable.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from pathlib import Path

from . import objects, report
from .kube import Kubectl, ToolError
from .objects import InputError
from .rules import Audit

KINDS = ("roles,clusterroles,rolebindings,clusterrolebindings,serviceaccounts,"
         "deployments,statefulsets,daemonsets,replicasets,cronjobs,jobs,pods")


def load_accept(path: Path | None) -> list[dict]:
    if not path:
        return []
    documents = objects.parse(path)
    if len(documents) != 1 or not isinstance(documents[0], dict) or documents[0].keys() != {"accept"}:
        raise InputError(f"{path.name}: expected a single accept list")
    return report.check_accept(documents[0]["accept"])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rbacaudit", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--accept", type=Path, help="YAML file of findings you have decided to live with")
    common.add_argument("--fail-on", choices=report.SEVERITIES, default="high")
    common.add_argument("--include-system", action="store_true", help="also audit what Kubernetes creates for itself")
    common.add_argument("--today", type=datetime.date.fromisoformat, help="date used for expiring exceptions")
    common.add_argument("--format", choices=["markdown", "json"], default="markdown")
    common.add_argument("--out", type=Path, help="folder for report.json and report.md")
    files = commands.add_parser("files", parents=[common], help="audit manifests")
    files.add_argument("paths", nargs="+", type=Path)
    live = commands.add_parser("live", parents=[common], help="audit a cluster. Reads only")
    live.add_argument("--context", required=True)
    live.add_argument("--as", dest="account", metavar="ACCOUNT", help="impersonate this account, to audit with fewer rights")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        accept = load_accept(args.accept)
        if args.command == "files":
            found = objects.load(args.paths)
        else:
            found = [o for o in Kubectl(args.context, args.account).items(KINDS) if not objects.owned(o)]
        audit = Audit(found, args.include_system)
        findings = audit.run()
        notes = [f"{audit.skipped} system objects were not audited; add --include-system to see them"] if audit.skipped else []
        result = report.build(findings, len(found) - audit.skipped, args.fail_on, accept, args.today, notes)
        texts = {"json": json.dumps(result, indent=2) + "\n", "markdown": report.markdown(result, "RBAC audit")}
        print(texts[args.format], end="")
        if args.out:
            args.out.mkdir(parents=True, exist_ok=True)
            for name, text in (("report.json", texts["json"]), ("report.md", texts["markdown"])):
                (args.out / name).write_text(text, encoding="utf-8", newline="\n")
        return 1 if result["result"] == "fail" else 0
    except (InputError, ToolError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
