# RBAC audit

Result: **fail** (fails on high or worse). 40 objects scanned: 2 critical, 4 high, 7 medium, 2 low.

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
| medium | RBAC007 | lab-apps/Role/lab-deployer | can create jobs, and so use any service account or Secret in the namespace |
| medium | RBAC007 | lab-apps/Role/lab-deployer | can create/patch/update deployments, and so use any service account or Secret in the namespace |
| medium | RBAC007 | local-path-storage/Role/local-path-provisioner-role | can create/patch/update pods, and so use any service account or Secret in the namespace |
| medium | RBAC007 | rbac-demo/Role/builder | can create/patch/update deployments, and so use any service account or Secret in the namespace |
| medium | TOKEN002 | local-path-storage/Deployment/local-path-provisioner | mounts a token for local-path-storage/local-path-provisioner-service-account, which has risky permissions (RBAC007) |
| low | TOKEN001 | local-path-storage/ServiceAccount/local-path-provisioner-service-account | does not turn off automatic token mounting |
| low | TOKEN001 | rbac-demo/ServiceAccount/builder | does not turn off automatic token mounting |

## Accepted

| Severity | Rule | Object | Reason |
| --- | --- | --- | --- |
| critical | BIND001 | ClusterRoleBinding/kubeadm:cluster-admins | kubeadm's administrator group, used by the kubeconfig that kind writes |

## Notes

- 208 system objects were not audited; add --include-system to see them
