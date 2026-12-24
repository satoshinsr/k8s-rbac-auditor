# Field guide

For someone acting on a report, or changing the auditor. The [README](../README.md) has the commands and [HOW_IT_WORKS.md](HOW_IT_WORKS.md) has the rules in detail.

## The pieces

| Path | Responsibility |
| --- | --- |
| `rbacaudit/rules.py` | `rule_risks` judges one entry in a role. `Audit` connects roles, bindings, accounts and pods |
| `rbacaudit/objects.py` | Reading files and finding the pod inside each kind of workload |
| `rbacaudit/kube.py` | Running `kubectl`, with impersonation if asked |
| `rbacaudit/report.py` | Severities, exceptions and the two report formats |
| `manifests/auditor.yaml` | The read-only account |
| `examples/kind-accept.yaml` | What a new kind cluster needs accepted |
| `tests/live_smoke.py` | The test against a real cluster |

## Reading a report

Start with `TOKEN002`. A wide role is a risk on paper, but a pod that carries a token for it is a way in: whoever takes over the pod has those permissions. Then look at `BIND` findings, which say who has access, and finally at the roles.

Ask the API server before you argue about a finding:

```bash
kubectl auth can-i --list -n NAMESPACE --as system:serviceaccount:NAMESPACE:ACCOUNT
```

For a subresource, use `kubectl auth can-i create pods --subresource=exec`. Written as `pods/exec`, it asks about a pod called `exec` and can give the wrong answer.

## Fixing findings

| Rule | Usual fix |
| --- | --- |
| `RBAC001`, `RBAC002` | List the verbs and resources the program uses. Its documentation or the API server's audit log will tell you |
| `RBAC003` | Mount the one Secret it needs, or list it in `resourceNames`. Grant only `get`: `resourceNames` is awkward to use with `list` |
| `RBAC007` | Often the point of the account. Keep it to one namespace, and keep other people's Secrets out of that namespace |
| `BIND003` | Give the workload its own service account |
| `BIND004`, `BIND005` | Delete the binding. Anybody who can create the missing half decides what it means |
| `TOKEN001`, `TOKEN003` | Set `automountServiceAccountToken: false` |

Most programs never call the Kubernetes API, and those don't need a token at all.

## When it goes wrong

| What you see | Cause | What to do |
| --- | --- | --- |
| `kubectl failed: Error from server (Forbidden)` | The account can't list one of the kinds | Apply `manifests/auditor.yaml` and use `--as` |
| `BIND004` for a role you know exists | You are auditing files and it is somewhere else | Pass that folder too, or accept the finding |
| `kubeadm:cluster-admins` on every kind cluster | It is the administrator's own access | Use `examples/kind-accept.yaml` |

## Changing it

**Add a role rule.** Add a check to `rule_risks` and a line to `test_rule_risks`. `can` handles verb wildcards and `group` handles API group wildcards. Resource wildcards belong to `RBAC002`, so that one bad line doesn't set off every rule.

**Read another kind of object.** Add it to `KINDS` in `cli.py` and to the role in `manifests/auditor.yaml`. A test fails if the two disagree.

After changing a rule, save the sample again with `python -m rbacaudit files examples/risky --out examples/sample-output`. A test compares it with the current output.
