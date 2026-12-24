"""The audit rules. Everything here works on plain objects, so files and clusters are treated alike."""

from __future__ import annotations

from typing import NamedTuple

from .objects import label, pod_spec
from .report import SEVERITIES, Finding

READ = {"get", "list", "watch"}
WRITE = {"create", "update", "patch"}
WORKLOADS = {"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "replicationcontrollers", "jobs", "cronjobs"}
ROLES = {"Role", "ClusterRole"}
BINDINGS = {"RoleBinding", "ClusterRoleBinding"}
# Present in every cluster, so a file that refers to them is not broken.
BUILT_IN = {"cluster-admin", "admin", "edit", "view"}
SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}
EVERYBODY = {
    "system:anonymous": "critical", "system:unauthenticated": "critical", "system:authenticated": "high",
    "system:serviceaccounts": "high",
}


class Risk(NamedTuple):
    severity: str
    rule: str
    message: str


def name(obj: dict) -> str:
    return (obj.get("metadata") or {}).get("name", "unnamed")


def namespace(obj: dict) -> str:
    return (obj.get("metadata") or {}).get("namespace") or "default"


def is_system(obj: dict) -> bool:
    """Objects Kubernetes creates for itself."""
    meta = obj.get("metadata") or {}
    return (
        name(obj).startswith("system:")
        or (meta.get("labels") or {}).get("kubernetes.io/bootstrapping") == "rbac-defaults"
        or meta.get("namespace") in SYSTEM_NAMESPACES
        or (obj["kind"] == "ServiceAccount" and name(obj) == "default")
    )


def lower(severity: str) -> str:
    return SEVERITIES[min(SEVERITIES.index(severity) + 1, len(SEVERITIES) - 1)]


def worst(severities) -> str:
    return min(severities, key=SEVERITIES.index)


def matches(resources: set[str], wanted: str) -> bool:
    """Explicit names and the `*/subresource` form. A bare `*` has its own rule."""
    return wanted in resources or ("/" in wanted and "*/" + wanted.split("/")[1] in resources)


def rule_risks(rule: dict) -> list[Risk]:
    """Judge one entry of a role's `rules`."""
    verbs, resources = set(rule.get("verbs") or []), set(rule.get("resources") or [])
    groups = set(rule.get("apiGroups") or [])
    every_verb = "*" in verbs
    if rule.get("nonResourceURLs"):
        if every_verb and "*" in rule["nonResourceURLs"]:
            return [Risk("medium", "RBAC002", "every verb on every non-resource URL")]
        return []

    def can(wanted: set[str]) -> list[str]:
        return sorted(wanted if every_verb else wanted & verbs)

    def group(wanted: str) -> bool:
        return "*" in groups or wanted in groups

    if every_verb and "*" in resources and "*" in groups:
        return [Risk("critical", "RBAC001", "every verb on every resource in every API group")]
    risks = []
    if "*" in resources:
        reach = "every resource in " + ("every API group" if "*" in groups else
                                        ", ".join(sorted(g or "the core group" for g in groups)))
        secrets = ", which includes reading Secrets" if group("") and can(READ) else ""
        risks.append(Risk("high", "RBAC002", f"{'every verb' if every_verb else ', '.join(sorted(verbs))} on {reach}{secrets}"))
    elif every_verb:
        risks.append(Risk("high", "RBAC002", f"every verb on {', '.join(sorted(resources))}"))
    elif "*" in groups:
        risks.append(Risk("medium", "RBAC002", f"{', '.join(sorted(resources))} in every API group"))
    if group("") and "secrets" in resources and can(READ):
        named = rule.get("resourceNames")
        risks.append(Risk("medium" if named else "high", "RBAC003",
                          f"can {'/'.join(can(READ))} " + (f"the Secrets {', '.join(sorted(named))}" if named else "Secrets")))
    if group("rbac.authorization.k8s.io"):
        for verb in can({"bind", "escalate"}):
            if resources & {"roles", "clusterroles"}:
                risks.append(Risk("critical", "RBAC004", f"can {verb} roles, so it can give itself more permissions"))
    people = sorted(resources & {"users", "groups", "serviceaccounts"})
    if people and can({"impersonate"}) and group(""):
        risks.append(Risk("critical", "RBAC004", f"can impersonate {', '.join(people)}"))
    if group("") and can({"create", "get"}):
        shells = [r for r in ("pods/exec", "pods/attach") if matches(resources, r)]
        if shells:
            risks.append(Risk("high", "RBAC005", f"can open a shell in pods through {', '.join(shells)}"))
        if matches(resources, "nodes/proxy"):
            risks.append(Risk("high", "RBAC005", "can run commands in any pod through nodes/proxy"))
    if group("") and matches(resources, "serviceaccounts/token") and can({"create"}):
        risks.append(Risk("high", "RBAC006", "can create tokens for service accounts"))
    launch = sorted(resources & WORKLOADS)
    if launch and (group("") or group("apps") or group("batch")) and can(WRITE):
        risks.append(Risk("medium", "RBAC007",
                          f"can {'/'.join(can(WRITE))} {', '.join(launch)}, and so use any service account or Secret in the namespace"))
    hooks = sorted(resources & {"mutatingwebhookconfigurations", "validatingwebhookconfigurations"})
    if hooks and group("admissionregistration.k8s.io") and can(WRITE):
        risks.append(Risk("high", "RBAC008", f"can change {', '.join(hooks)}"))
    if group("certificates.k8s.io") and matches(resources, "certificatesigningrequests/approval") and can({"update", "patch"}):
        risks.append(Risk("high", "RBAC008", "can approve certificate requests"))
    return risks


class Audit:
    def __init__(self, objects: list[dict], include_system: bool = False):
        self.objects, self.include_system = objects, include_system
        self.roles = {self.role_key(o): o for o in objects if o["kind"] in ROLES}
        self.bindings = [o for o in objects if o["kind"] in BINDINGS]
        self.accounts = {(namespace(o), name(o)): o for o in objects if o["kind"] == "ServiceAccount"}
        self.skipped = 0

    @staticmethod
    def role_key(role: dict) -> tuple[str, str, str]:
        return role["kind"], namespace(role) if role["kind"] == "Role" else "", name(role)

    @staticmethod
    def reference(binding: dict) -> tuple[str, str, str]:
        ref = binding.get("roleRef") or {}
        return ref.get("kind", ""), namespace(binding) if ref.get("kind") == "Role" else "", ref.get("name", "")

    def risks(self, key: tuple[str, str, str]) -> list[Risk]:
        if key == ("ClusterRole", "", "cluster-admin"):
            return [Risk("critical", "RBAC001", "cluster-admin")]
        role = self.roles.get(key)
        return [risk for rule in (role or {}).get("rules") or [] for risk in rule_risks(rule)]

    def wanted(self, obj: dict) -> bool:
        if self.include_system or not is_system(obj):
            return True
        self.skipped += 1
        return False

    def bound_to(self, account: tuple[str, str]) -> list[dict]:
        """Bindings that reach a service account, by name or through its groups."""
        space, own = account
        groups = {"system:serviceaccounts", f"system:serviceaccounts:{space}", "system:authenticated"}
        found = []
        for binding in self.bindings:
            for subject in binding.get("subjects") or []:
                direct = subject.get("kind") == "ServiceAccount" and subject.get("name") == own \
                    and (subject.get("namespace") or namespace(binding)) == space
                if direct or (subject.get("kind") == "Group" and subject.get("name") in groups):
                    found.append(binding)
                    break
        return found

    def check_role(self, role: dict) -> list[Finding]:
        used = any(self.reference(b) == self.role_key(role) for b in self.bindings)
        return [
            Finding(risk.severity if used else lower(risk.severity), risk.rule, label(role),
                    risk.message + ("" if used else " (not bound to anybody)"))
            for risk in self.risks(self.role_key(role))
        ]

    def check_binding(self, binding: dict) -> list[Finding]:
        where, key = label(binding), self.reference(binding)
        found = []

        def add(severity: str, rule: str, message: str) -> None:
            found.append(Finding(severity, rule, where, message))

        if key == ("ClusterRole", "", "cluster-admin"):
            wide = binding["kind"] == "ClusterRoleBinding"
            add("critical" if wide else "high", "BIND001",
                "grants cluster-admin " + ("over the whole cluster" if wide else "inside its namespace"))
        if key not in self.roles and not (key[0] == "ClusterRole" and (key[2] in BUILT_IN or key[2].startswith("system:"))):
            add("medium", "BIND004", f"refers to {key[0]} {key[2]}, which does not exist here. Whoever creates it decides what this grants")
        for subject in binding.get("subjects") or []:
            kind, own = subject.get("kind"), subject.get("name", "")
            if kind != "ServiceAccount":
                if own in EVERYBODY:
                    add(EVERYBODY[own], "BIND002", f"grants {key[2]} to {own}")
                continue
            space = subject.get("namespace") or namespace(binding)
            if own == "default":
                # As serious as the role itself, and never less than medium.
                add(worst(["medium", *(risk.severity for risk in self.risks(key))]), "BIND003", f"grants {key[2]} to {space}/default, which every pod there uses unless told otherwise")
            elif (space, own) not in self.accounts:
                add("medium", "BIND005", f"grants {key[2]} to service account {space}/{own}, which does not exist here")
        return found

    def check_account(self, account: dict) -> list[Finding]:
        if account.get("automountServiceAccountToken") is False:
            return []
        return [Finding("low", "TOKEN001", label(account), "does not turn off automatic token mounting")]

    def check_workload(self, workload: dict, pod: dict) -> list[Finding]:
        account = (namespace(workload), pod.get("serviceAccountName") or pod.get("serviceAccount") or "default")
        # The pod's own setting wins, then the account's, and the default is to mount.
        automount = pod.get("automountServiceAccountToken")
        if automount is None:
            automount = self.accounts.get(account, {}).get("automountServiceAccountToken")
        projected = any(
            source.get("serviceAccountToken")
            for volume in pod.get("volumes") or []
            # The admission plugin adds a volume with this prefix to live pods. It is the automatic mount itself.
            if not str(volume.get("name", "")).startswith("kube-api-access-")
            for source in (volume.get("projected") or {}).get("sources") or []
        )
        if automount is False and not projected:
            return []
        where, who = label(workload), f"{account[0]}/{account[1]}"
        bindings = self.bound_to(account)
        risks = {(r.severity, r.rule) for b in bindings for r in self.risks(self.reference(b))}
        if risks:
            rules = ", ".join(sorted({rule for _, rule in risks}))
            return [Finding(worst(s for s, _ in risks), "TOKEN002", where, f"mounts a token for {who}, which has risky permissions ({rules})")]
        if not bindings:
            return [Finding("low", "TOKEN003", where, f"mounts a token for {who}, which has no permissions to use it for")]
        return []

    def run(self) -> list[Finding]:
        findings: list[Finding] = []
        for obj in self.objects:
            if not self.wanted(obj):
                continue
            pod = pod_spec(obj)
            if obj["kind"] in ROLES:
                findings += self.check_role(obj)
            elif obj["kind"] in BINDINGS:
                findings += self.check_binding(obj)
            elif obj["kind"] == "ServiceAccount":
                findings += self.check_account(obj)
            elif pod is not None:
                findings += self.check_workload(obj, pod)
        return findings
