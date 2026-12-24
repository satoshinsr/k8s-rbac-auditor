# RBAC audit

Result: **fail** (fails on high or worse). 11 objects scanned: 2 critical, 4 high, 3 medium, 1 low.

| Severity | Rule | Object | Message |
| --- | --- | --- | --- |
| critical | BIND003 | rbac-demo/RoleBinding/default-everything | grants rbac-demo-everything to rbac-demo/default, which every pod there uses unless told otherwise |
| critical | RBAC001 | ClusterRole/rbac-demo-everything | every verb on every resource in every API group |
| high | RBAC002 | rbac-demo/Role/builder | every verb on deployments |
| high | RBAC003 | rbac-demo/Role/builder | can get/list Secrets |
| high | RBAC005 | rbac-demo/Role/builder | can open a shell in pods through pods/exec |
| high | TOKEN002 | rbac-demo/Deployment/builder | mounts a token for rbac-demo/builder, which has risky permissions (RBAC002, RBAC003, RBAC005, RBAC007) |
| medium | BIND004 | rbac-demo/RoleBinding/leftovers | refers to Role deleted-role, which does not exist here. Whoever creates it decides what this grants |
| medium | BIND005 | rbac-demo/RoleBinding/leftovers | grants deleted-role to service account rbac-demo/deleted-account, which does not exist here |
| medium | RBAC007 | rbac-demo/Role/builder | can create/patch/update deployments, and so use any service account or Secret in the namespace |
| low | TOKEN001 | rbac-demo/ServiceAccount/builder | does not turn off automatic token mounting |
