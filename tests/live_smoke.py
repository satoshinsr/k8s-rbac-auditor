"""Live test against a kind cluster. Not collected by pytest; run it directly:

    python tests/live_smoke.py --cluster portfolio-lab

It applies manifests/ and examples/risky/, compares the findings with what the API server
really allows, and deletes both again whatever happens.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from rbacaudit.cli import main as rbacaudit  # noqa: E402
from rbacaudit.kube import Kubectl, ToolError  # noqa: E402

AUDITOR = "system:serviceaccount:rbac-audit:auditor"
FOLDERS = [str(ROOT / "manifests"), str(ROOT / "examples/risky")]
ACCEPT = ROOT / "examples/kind-accept.yaml"


def call(*args) -> tuple[int, dict]:
    output = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
        code = rbacaudit([*map(str, args), "--format", "json"])
    return code, json.loads(output.getvalue() or "{}")


def demo(report: dict) -> set[tuple[str, str]]:
    """The findings about this test's own objects."""
    return {(f["rule"], f["object"]) for f in report["findings"] if "rbac-demo" in f["object"]}


def allowed(context: str, account: str, verb: str, resource: str, namespace: str = "rbac-demo") -> bool:
    # can-i reads "pods/exec" as a pod called exec, so a subresource needs its own option.
    resource, _, sub = resource.partition("/")
    extra = [f"--subresource={sub}"] if sub else []
    result = subprocess.run(["kubectl", "--context", context, "auth", "can-i", verb, resource, *extra, "-n", namespace, "--as", account],
                            capture_output=True, text=True, timeout=30, check=False)
    return result.stdout.strip() == "yes"


def listed(wrong: list[str]) -> str:
    return f", not {'; '.join(wrong)}" if wrong else ""


def scenarios(kubectl: Kubectl, context: str, out: Path | None):
    live = ["live", "--context", context, "--as", AUDITOR, "--accept", ACCEPT]

    code, before = call(*live)
    yield "the lab baseline has nothing at high or above", code == 0 and not demo(before), f"exit code {code}, {before.get('summary')}"

    kubectl("apply", "-f", FOLDERS[1])
    code, report = call(*live, *(["--out", out] if out else []))
    _, offline = call("files", FOLDERS[1])
    same = demo(report) == {(f["rule"], f["object"]) for f in offline["findings"]}
    yield "the live audit finds the same as the file audit", code == 1 and same, f"exit code {code}, {len(demo(report))} findings in both"

    builder, reader, default = (f"system:serviceaccount:rbac-demo:{n}" for n in ("builder", "reader", "default"))
    cases = [(builder, "list", "secrets", True), (builder, "create", "pods/exec", True), (builder, "delete", "deployments.apps", True),
             (default, "delete", "secrets", True), (reader, "get", "secrets", False), (reader, "get", "configmaps", True)]
    wrong = [f"{a.rpartition(':')[2]} {v} {r}" for a, v, r, expected in cases if allowed(context, a, v, r) is not expected]
    yield "the API server agrees with the findings", not wrong, f"{len(cases) - len(wrong)} of {len(cases)} answers as expected{listed(wrong)}"

    cases = [("list", "roles.rbac.authorization.k8s.io", True), ("list", "pods", True), ("get", "secrets", False), ("list", "secrets", False),
             ("create", "pods", False), ("delete", "roles.rbac.authorization.k8s.io", False)]
    wrong = [f"{v} {r}" for v, r, expected in cases if allowed(context, AUDITOR, v, r) is not expected]
    yield "the auditor account can list, and can't read Secrets or change anything", not wrong, f"{len(cases) - len(wrong)} of {len(cases)} answers as expected{listed(wrong)}"

    code, _ = call("live", "--context", context, "--as", reader)
    yield "an account without the rights gets an error, not a pass", code == 2, f"exit code {code}"

    kubectl("delete", "-f", FOLDERS[1], "--ignore-not-found", "--timeout=120s", timeout=130)
    code, after = call(*live)
    yield "the audit is back to where it started", code == 0 and after == before, f"exit code {code}, report identical: {after == before}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cluster", default="portfolio-lab", help="kind cluster name")
    parser.add_argument("--out", type=Path, help="save the report on the risky objects here")
    args = parser.parse_args()
    context = f"kind-{args.cluster}"
    kubectl = Kubectl(context)
    failed = total = 0
    try:
        if kubectl("get", "namespace", "rbac-audit", "rbac-demo", "--ignore-not-found", "-o", "name").strip():
            raise ToolError("rbac-audit or rbac-demo already exists; delete it first")
    except ToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        kubectl("apply", "-f", FOLDERS[0])
        for name, ok, detail in scenarios(kubectl, context, args.out):
            total, failed = total + 1, failed + (not ok)
            print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}", flush=True)
    except ToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        for folder in FOLDERS:
            kubectl("delete", "-f", folder, "--ignore-not-found", "--timeout=120s", timeout=130)
    print(f"{total - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
