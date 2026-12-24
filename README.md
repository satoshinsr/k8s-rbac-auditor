# k8s-rbac-auditor

Finds Kubernetes permissions that are wider than they need to be, and pods that carry a service account token for no reason. It reads manifests or a running cluster, and changes nothing.

[Sample report](examples/sample-output/report.md) · [Report from a live cluster](examples/live-output/report.md) · [Field guide](docs/FIELD_GUIDE.md) · [How it works](docs/HOW_IT_WORKS.md) · [Build log](docs/BUILD_LOG.md) · [Licence](LICENSE)

## Requirements

- Python 3.10 or later, and PyYAML
- `kubectl`, for auditing a cluster

## Quickstart

Run these from the repository root.

```bash
python -m pip install -r requirements.txt
python -m rbacaudit files examples/risky
python -m rbacaudit live --context kind-portfolio-lab --accept examples/kind-accept.yaml
```

The first fails on purpose. `examples/risky` is a collection of mistakes, so don't apply it to a cluster you care about.

## Auditing with fewer rights

The audit doesn't need an administrator. `manifests/auditor.yaml` creates an account that can list the objects the audit reads. It can't read Secrets or change anything:

```bash
kubectl --context kind-portfolio-lab apply -f manifests/auditor.yaml
python -m rbacaudit live --context kind-portfolio-lab --as system:serviceaccount:rbac-audit:auditor
```

Your own account has to be allowed to impersonate it.

## Options

| Option | What it does |
| --- | --- |
| `--fail-on LEVEL` | `critical`, `high` (default), `medium` or `low` |
| `--accept FILE` | Findings you have decided to live with, each with a reason |
| `--include-system` | Also audits what Kubernetes creates for itself |
| `--out DIR` | Saves `report.json` and `report.md` |
| `--format json` | Prints JSON instead of Markdown |

Exit codes: 0 when nothing reaches the limit, 1 when something does, and 2 when the audit couldn't run.

## What it looks for

| Rule | Severity | Finds |
| --- | --- | --- |
| `RBAC001` | critical | Every verb on every resource in every API group |
| `RBAC002` | high or medium | Any other wildcard |
| `RBAC003` | high | Reading Secrets. Medium if they are listed by name |
| `RBAC004` | critical | `bind`, `escalate` or `impersonate` |
| `RBAC005` | high | A shell in pods, through `pods/exec`, `pods/attach` or `nodes/proxy` |
| `RBAC006` | high | Creating service account tokens |
| `RBAC007` | medium | Creating or changing workloads |
| `RBAC008` | high | Changing admission webhooks or approving certificates |
| `BIND001` | critical | `cluster-admin` over the cluster. High inside one namespace |
| `BIND002` | critical or high | Permissions for anonymous users, or for everybody |
| `BIND003` | medium or higher | Permissions for a `default` service account |
| `BIND004`, `BIND005` | medium | A binding to a role or service account that doesn't exist |
| `TOKEN001` | low | A service account that mounts its token by default |
| `TOKEN002` | as the role | A pod carrying a token with risky permissions |
| `TOKEN003` | low | A pod carrying a token it has no permissions for |

Role findings drop one level when nothing is bound to the role.

## Limits

- It knows about RBAC only. Permissions from a cloud provider or a webhook authoriser are invisible to it.
- It can't say who is in a group, because Kubernetes doesn't know either.
- It doesn't look for long-lived token Secrets, since listing those means being able to read all Secrets.
- When auditing files, a role that lives in another repository is reported as missing.

## Tests

```bash
python -m pip install -r tests/requirements.txt
python -m pytest
python tests/live_smoke.py --cluster portfolio-lab
```

The first test command needs no cluster. The last one applies the risky example for a few seconds and removes it, so use a throwaway cluster.
