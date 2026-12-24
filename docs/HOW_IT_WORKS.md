# How it works

A reference to the rules. The [field guide](FIELD_GUIDE.md) covers using and changing them.

## One audit

1. Objects are read from files, or with a single `kubectl get` across all namespaces. Pods, Jobs and ReplicaSets that belong to a controller are dropped, because the controller has the same template.
2. System objects are set aside and counted. The count is in the report's notes.
3. Each role is judged one entry at a time, each binding by what it refers to and whom it names, and each pod by the token it carries.
4. Accepted findings are separated, and the rest are compared with `--fail-on`.

## System objects

These are skipped unless you pass `--include-system`:

- names starting with `system:`
- objects labelled `kubernetes.io/bootstrapping: rbac-defaults`
- everything in `kube-system`, `kube-public` and `kube-node-lease`
- the `default` service account that every namespace gets

Skipped roles still count when something refers to them. A binding of yours to `cluster-admin` is reported, although the role itself isn't.

## Severity

A role that isn't bound to anybody is reported one level lower, with a note saying so. It is still worth fixing, because the next person may bind it.

A binding to a `default` service account is as serious as the role it grants, and at least medium.

A wildcard resource gives one `RBAC002` finding rather than one for every rule it covers. The message says when it includes reading Secrets.

## Tokens

A pod carries a token in either of two ways.

**Automatic mounting.** The pod's `automountServiceAccountToken` decides. If the pod doesn't set it, the service account's setting decides. If neither does, Kubernetes mounts the token.

**A projected volume.** A pod can ask for a token in `volumes`, and that works even with automatic mounting off. Volumes named `kube-api-access-*` are ignored here, since Kubernetes adds those itself for the first case.

The permissions behind a token come from bindings that name the service account, and from bindings to `system:serviceaccounts`, `system:serviceaccounts:NAMESPACE` or `system:authenticated`. With risky permissions the finding is `TOKEN002`, at the level of the worst one. With no bindings at all it is `TOKEN003`. With harmless permissions there is no finding.

## Report

The JSON report follows [`schema/report.schema.json`](../schema/report.schema.json). Findings are sorted and there is no timestamp, so the same objects give the same bytes. The exception is an accept list with `expires` dates, which depends on today's date or on `--today`.

An exception applies when its rule is equal and its `object` pattern matches. `*` is a wildcard. Accepted findings stay in the report with their reason, and expired or unused exceptions are listed in the notes.
