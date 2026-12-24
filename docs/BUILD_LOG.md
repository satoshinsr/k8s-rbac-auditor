# Build log

Initial release, December 2026.

## Test environment

Windows 11 with Docker Desktop (engine 29.10.2), kind v0.33.0, kubectl v1.36.1 and Python 3.14.6. The cluster was one kind node running Kubernetes v1.37.0, with the `k8s-lab-baseline` namespaces and roles applied.

## What was run

Offline:

- `python -m pytest`: 65 passed, 0 skipped, 0 failed. This includes checks of the report against its JSON schema.
- The file audit in the README's quickstart. The auditor's own manifest has no findings at any level.

Against the live cluster, `python tests/live_smoke.py --out examples/live-output`: 6 passed, 0 failed.

- With one accepted finding, the cluster had nothing at high or above beforehand.
- After applying `examples/risky`, the live audit gave the same 10 findings as the file audit.
- `kubectl auth can-i` agreed with the findings in 6 of 6 questions about the example's accounts.
- The read-only account ran every audit. In 6 of 6 questions it could list what it needs, and couldn't read Secrets or change anything.
- An account without those rights got exit code 2.
- After removing the example, the report was identical to the first one.

Separately, `live --include-system` read 233 objects and finished, reporting 6 critical and 25 high findings on Kubernetes' own roles and bindings. Those weren't reviewed one by one.

[examples/live-output](../examples/live-output/report.md) is the report on the risky objects, unedited. It also shows four medium findings and one low one that belong to the cluster itself. Two of the medium ones are about `lab-deployer` in the lab baseline, whose job is to create workloads.

An earlier run failed one check because the test asked `can-i` about `pods/exec`, which it reads as a pod called `exec`. The test was corrected to use `--subresource`. The auditor was not changed.

## What was not run

- A pod using one of the risky accounts. The example Deployment has no replicas on purpose, so `TOKEN002` was tested on its template.
- Aggregated ClusterRoles in files. A cluster fills in their rules, but a file doesn't have them.
- Clusters other than kind, and Linux or macOS hosts.
- Python versions other than 3.14.

## Decisions

- The auditor account can `list` but not `get`. Listing returns everything the audit needs.
- There is no fix command. Removing a permission can break a program in ways this tool can't see.
