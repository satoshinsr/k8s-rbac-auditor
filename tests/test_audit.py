"""Audit rules, files and exit codes. No cluster needed."""

import json
import subprocess
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from rbacaudit import cli, kube, objects, report
from rbacaudit.objects import InputError
from rbacaudit.report import Finding
from rbacaudit.rules import Audit, rule_risks

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
SCHEMA = Draft202012Validator(json.loads((ROOT / "schema/report.schema.json").read_text(encoding="utf-8")))
RBAC = "rbac.authorization.k8s.io"


def run(capsys, *args):
    code = cli.main([*map(str, args), "--format", "json"])
    captured = capsys.readouterr()
    return code, json.loads(captured.out) if captured.out else captured.err


def obj(kind, name, namespace="n", **fields):
    meta = {"name": name, **({"namespace": namespace} if namespace else {}), **fields.pop("metadata", {})}
    return {"apiVersion": "v1", "kind": kind, "metadata": meta, **fields}


def role(name="r", rules=(), kind="Role", **extra):
    return obj(kind, name, None if kind == "ClusterRole" else "n", rules=list(rules), **extra)


def rule(groups, resources, verbs, **extra):
    return {"apiGroups": groups.split(","), "resources": resources.split(","), "verbs": verbs.split(","), **extra}


def binding(ref="Role/r", subject=("ServiceAccount", "app"), kind="RoleBinding", name="b"):
    ref_kind, ref_name = ref.split("/")
    who = {"kind": subject[0], "name": subject[1], **({"namespace": "n"} if subject[0] == "ServiceAccount" else {})}
    return obj(kind, name, None if kind == "ClusterRoleBinding" else "n", roleRef={"kind": ref_kind, "name": ref_name}, subjects=[who])


def account(name="app", automount=False):
    return obj("ServiceAccount", name, **({} if automount is None else {"automountServiceAccountToken": automount}))


def pod(**spec):
    return obj("Pod", "p", spec={"serviceAccountName": "app", "containers": [], **spec})


def audit(*items, **options):
    return [(f.rule, f.severity) for f in sorted(Audit(list(items), **options).run(), key=report.order)]


SECRETS = rule("", "secrets", "get")


# Role rules

@pytest.mark.parametrize("entry, expected", [
    (rule("*", "*", "*"), [("RBAC001", "critical")]),
    (rule("", "*", "get"), [("RBAC002", "high")]), (rule("apps", "deployments", "*"), [("RBAC002", "high"), ("RBAC007", "medium")]),
    (rule("*", "widgets", "get"), [("RBAC002", "medium")]),
    (rule("", "secrets", "list"), [("RBAC003", "high")]), (rule("", "secrets", "create"), []), (rule("example.com", "secrets", "get"), []),
    (rule("", "secrets", "get", resourceNames=["one"]), [("RBAC003", "medium")]),
    (rule(RBAC, "roles", "bind"), [("RBAC004", "critical")]), (rule(RBAC, "clusterroles", "get,escalate"), [("RBAC004", "critical")]),
    (rule(RBAC, "roles", "create"), []), (rule("", "users,groups", "impersonate"), [("RBAC004", "critical")]),
    (rule("", "pods/exec", "create"), [("RBAC005", "high")]), (rule("", "*/exec", "create"), [("RBAC005", "high")]),
    (rule("", "nodes/proxy", "get"), [("RBAC005", "high")]), (rule("", "serviceaccounts/token", "create"), [("RBAC006", "high")]),
    (rule("batch", "jobs", "create"), [("RBAC007", "medium")]), (rule("batch", "jobs", "get,list,delete"), []),
    (rule("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "patch"), [("RBAC008", "high")]),
    (rule("certificates.k8s.io", "certificatesigningrequests/approval", "update"), [("RBAC008", "high")]),
    (rule("", "configmaps", "get,list,watch"), []), ({"nonResourceURLs": ["*"], "verbs": ["*"]}, [("RBAC002", "medium")]),
    ({"nonResourceURLs": ["/healthz"], "verbs": ["get"]}, []), ({}, []),
])
def test_rule_risks(entry, expected):
    assert [(r.rule, r.severity) for r in rule_risks(entry)] == expected


@pytest.mark.parametrize("groups, verbs, mentioned", [("", "get", True), ("*", "list", True), ("apps", "get", False), ("", "delete", False)])
def test_wildcard_says_when_it_covers_secrets(groups, verbs, mentioned):
    assert ("Secrets" in rule_risks(rule(groups, "*", verbs))[0].message) is mentioned


# Bindings

def test_an_unbound_role_is_one_level_lower():
    assert audit(role(rules=[SECRETS])) == [("RBAC003", "medium")]
    assert audit(role(rules=[SECRETS]), binding(), account()) == [("RBAC003", "high")]


@pytest.mark.parametrize("kind, severity", [("ClusterRoleBinding", "critical"), ("RoleBinding", "high")])
def test_cluster_admin(kind, severity):
    assert audit(binding("ClusterRole/cluster-admin", kind=kind), account()) == [("BIND001", severity)]


@pytest.mark.parametrize("group, expected", [
    ("system:anonymous", [("BIND002", "critical")]), ("system:authenticated", [("BIND002", "high")]), ("developers", [])])
def test_wide_subjects(group, expected):
    assert audit(role(), binding(subject=("Group", group))) == expected


def test_default_account_is_as_bad_as_its_role():
    who = ("ServiceAccount", "default")
    assert audit(role(), binding(subject=who)) == [("BIND003", "medium")]
    assert ("BIND003", "critical") in audit(role(rules=[rule("*", "*", "*")]), binding(subject=who))


def test_dangling_references():
    assert audit(binding("Role/gone"), account()) == [("BIND004", "medium")]
    assert audit(role(), binding()) == [("BIND005", "medium")]
    assert audit(binding("ClusterRole/view"), account()) == []


def test_a_role_in_another_namespace_does_not_count():
    other = role()
    other["metadata"]["namespace"] = "elsewhere"
    assert ("BIND004", "medium") in audit(other, binding(), account())


# Tokens

@pytest.mark.parametrize("on_account, on_pod, mounted", [
    (None, None, True), (True, None, True), (False, None, False), (False, True, True), (None, False, False), (True, False, False)])
def test_the_pod_setting_wins(on_account, on_pod, mounted):
    spec = {} if on_pod is None else {"automountServiceAccountToken": on_pod}
    assert (("TOKEN003", "low") in audit(account(automount=on_account), pod(**spec))) is mounted


def token_volume(name):
    return {"volumes": [{"name": name, "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}]}


def test_projected_tokens_count_even_when_automount_is_off():
    assert audit(account(), pod(**token_volume("vault"))) == [("TOKEN003", "low")]
    assert audit(account(), pod(**token_volume("kube-api-access-x1"))) == []


def test_token_severity_follows_the_permissions():
    live = pod(automountServiceAccountToken=True)
    assert ("TOKEN002", "high") in audit(role(rules=[SECRETS]), binding(), account(), live)
    assert audit(role(rules=[rule("", "configmaps", "get")]), binding(), account(), live) == []
    admin = audit(binding("ClusterRole/cluster-admin", kind="ClusterRoleBinding"), account(), live)
    assert ("TOKEN002", "critical") in admin


def test_permissions_through_a_group_are_found():
    group = binding(subject=("Group", "system:serviceaccounts:n"))
    assert ("TOKEN002", "high") in audit(role(rules=[SECRETS]), group, account(), pod(automountServiceAccountToken=True))


def test_account_that_mounts_by_default():
    assert audit(account(automount=None)) == [("TOKEN001", "low")] and audit(account()) == []


# System objects

@pytest.mark.parametrize("item", [
    role("system:x", [SECRETS], "ClusterRole"), account("default", None),
    role("admin", [SECRETS], "ClusterRole", metadata={"labels": {"kubernetes.io/bootstrapping": "rbac-defaults"}}),
    obj("ServiceAccount", "kindnet", "kube-system")])
def test_system_objects_are_opt_in(item):
    hidden = Audit([item])
    assert hidden.run() == [] and hidden.skipped == 1
    assert audit(item, include_system=True)


# Exceptions and the report

def test_exceptions(capsys, tmp_path):
    path = tmp_path / "accept.yaml"
    everything = [{"rule": r, "object": "*", "reason": "a demo"} for r in ("RBAC001", "RBAC002", "RBAC003", "RBAC005", "TOKEN002", "BIND003")]
    path.write_text(yaml.safe_dump({"accept": everything}), encoding="utf-8")
    code, result = run(capsys, "files", EXAMPLES / "risky", "--accept", path)
    SCHEMA.validate(result)
    assert code == 0 and result["accepted"] and result["summary"]["medium"]
    path.write_text("accept: [{rule: RBAC001, object: '*', reason: old, expires: 2026-01-01}]", encoding="utf-8")
    code, result = run(capsys, "files", EXAMPLES / "risky", "--accept", path, "--today", "2026-02-01")
    assert code == 1 and "expired" in result["notes"][0]


@pytest.mark.parametrize("text", ["accept: x", "- a", "other: []", "accept: [{rule: a, object: b}]", "accept: [{rule: a, object: b, reason: c, expires: soon}]"])
def test_bad_accept_files(capsys, tmp_path, text):
    path = tmp_path / "accept.yaml"
    path.write_text(text, encoding="utf-8")
    assert run(capsys, "files", EXAMPLES / "risky", "--accept", path)[0] == 2


def test_shipped_accept_list_is_valid():
    assert cli.load_accept(EXAMPLES / "kind-accept.yaml")


def test_order_does_not_matter():
    findings = [Finding("low", "B", "o", "m"), Finding("high", "A", "o", "m")]
    assert report.build(findings, 1, "high") == report.build(findings[::-1] * 2, 1, "high")


# Command line and files

def test_sample_output_is_current(capsys):
    code, result = run(capsys, "files", EXAMPLES / "risky")
    SCHEMA.validate(result)
    assert code == 1 and result == json.loads((EXAMPLES / "sample-output/report.json").read_text(encoding="utf-8"))
    assert report.markdown(result, "RBAC audit") == (EXAMPLES / "sample-output/report.md").read_text(encoding="utf-8")


def test_the_auditor_passes_its_own_audit(capsys):
    code, result = run(capsys, "files", ROOT / "manifests", "--fail-on", "low")
    assert code == 0 and result["findings"] == []


def test_the_auditor_can_list_every_kind_it_asks_for_and_nothing_else():
    reader = next(o for o in objects.load([ROOT / "manifests"]) if o["kind"] == "ClusterRole")
    assert sorted(r for entry in reader["rules"] for r in entry["resources"]) == sorted(cli.KINDS.split(","))
    assert {v for entry in reader["rules"] for v in entry["verbs"]} == {"list"}


def test_live_reads_only_and_passes_the_account(monkeypatch, capsys):
    calls = []
    items = [role(rules=[SECRETS]), binding(), account(), pod(automountServiceAccountToken=True)]
    items[-1]["metadata"]["ownerReferences"] = [{"controller": True}]
    monkeypatch.setattr(kube.subprocess, "run", lambda c, **k: calls.append(c) or subprocess.CompletedProcess(c, 0, json.dumps({"items": items}), ""))
    code, result = run(capsys, "live", "--context", "kind-demo", "--as", "system:serviceaccount:a:b")
    assert code == 1 and result["scanned"] == 3
    assert calls == [["kubectl", "--context", "kind-demo", "--as", "system:serviceaccount:a:b", "get", cli.KINDS, "-o", "json", "--all-namespaces"]]


def test_errors_exit_with_2(monkeypatch, capsys):
    monkeypatch.setattr(kube.subprocess, "run", lambda c, **k: subprocess.CompletedProcess(c, 1, "", "Forbidden"))
    assert run(capsys, "live", "--context", "x") == (2, "error: kubectl failed: Forbidden\n")
    assert run(capsys, "files", "nowhere")[0] == 2


def test_yaml_errors_do_not_quote_the_file(tmp_path):
    path = tmp_path / "x.yaml"
    path.write_text("a: 1\nprivate: [text\n", encoding="utf-8")
    with pytest.raises(InputError) as caught:
        objects.load([path])
    assert "line" in str(caught.value) and "private" not in str(caught.value)
