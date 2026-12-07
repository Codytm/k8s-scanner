# k8sscan

A Kubernetes misconfiguration scanner. It catches mistakes in manifests before they become outages, security issues, or wasted time.

## What it is right now

A command-line tool that reads local Kubernetes YAML and reports common misconfigurations. Each finding has a severity, the file and resource that triggered it, a short explanation, and a concrete fix.

```powershell
k8sscan scan .\manifests
k8sscan scan app.yaml extra.yaml
k8sscan scan .\manifests --format json --min-severity high
```

It accepts files and directories, including multi-document YAML. Directories are scanned recursively for `.yaml` and `.yml`. Empty documents, non-mappings, and objects without `apiVersion` and `kind` are skipped. Parse errors name the file and the rest of the scan continues.

The scanner walks Pods and the pod template of Deployments, StatefulSets, DaemonSets, Jobs, ReplicaSets, and CronJobs, including `initContainers` and `ephemeralContainers`. Container `securityContext` overrides the pod `securityContext` for `runAsUser` and `runAsNonRoot`. `privileged` and `allowPrivilegeEscalation` are read from the container only, matching Kubernetes.

| Rule | Severity | What it flags |
| --- | --- | --- |
| `missing-resources` | medium | A container is missing `cpu` or `memory` in `resources.requests` or `resources.limits` |
| `missing-probes` | medium | A container has no `readinessProbe` or no `livenessProbe` (one finding each) |
| `latest-tag` | high | An image has no tag, an empty tag, or the `latest` tag. A digest with no tag is allowed |
| `run-as-root` | high | `runAsUser: 0`, `runAsNonRoot: false`, or neither `runAsNonRoot: true` nor a non-zero `runAsUser` |
| `privileged-container` | high | `privileged: true`, or `allowPrivilegeEscalation` missing or true |
| `hardcoded-secret` | critical | A Secret manifest contains `data` or `stringData`, or an env var with a plaintext `value` whose name looks like a password, secret, token, API key, or private key. `valueFrom` is not a finding |
| `host-namespace` | high | `hostNetwork`, `hostPID`, or `hostIPC` is true |
| `missing-network-policy` | medium | A namespace has a workload and the scanned files contain no NetworkPolicy in that namespace |

Exit codes are ready for CI: `0` when the scan is clean, `1` when findings remain at or above `--min-severity`, and `2` when a path is missing, a file cannot be parsed, or the command is used incorrectly. `--format json` prints a list of findings so a later automation can comment without parsing prose.

There is no cluster access, no container image, and no pull-request integration yet. Rules are plain Python checks. An LLM does not decide whether a rule fired.

### Requirements

Python 3.11 or newer.

### Install

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

### Tests

```powershell
pytest
```

### Text output

```
[HIGH] run-as-root
  file: deploy.yaml:12
  resource: Deployment/default/api
  container: api
  message: Container sets runAsUser to 0, so the process runs as root.
  fix: Set securityContext.runAsNonRoot: true and securityContext.runAsUser to a non-zero UID, for example 1000.
```

## What I want it to become

The CLI is the first milestone. The same rule engine should grow into a tool a team can run locally, in CI, and inside a cluster.

1. **Container image.** Package the same CLI so it can run as a Kubernetes Job or Deployment, scanning a mounted manifest volume.
2. **Pull-request checks.** A GitHub Action runs `k8sscan scan --format json` on pull requests, comments with the findings, and fails the check on high or critical issues.
3. **Concrete patches.** Turn a finding's fix into a YAML diff, and later open a pull request that applies it.
4. **Live-cluster scanning.** Read Pods, workloads, NetworkPolicies, and Secret metadata from the API and reuse the same rules. That mode needs RBAC limited to the kinds the scanner lists.
5. **Terraform for the scanner itself.** Provision the namespace and RBAC used to run the scanner, separate from the manifests it inspects.
6. **A pipeline that ships it.** Build, test, and publish the image in a way that fits GitOps (GitHub Actions, with Argo CD or Flux as a later deploy step).
7. **An optional explanation layer.** After the rule engine is solid, an LLM can rewrite explanations, draft stronger fix suggestions, rank findings by blast radius, and write the pull-request comment. It must not decide whether a rule fired.

The findings stay structured on purpose. Later stages should consume that model instead of replacing the checks.
