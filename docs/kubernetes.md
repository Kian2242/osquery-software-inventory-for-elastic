[Back to the README](../README.md)

# Kubernetes containers

The Kubernetes pack runs in the Elastic Agent DaemonSet, one agent per node, and reads the package databases of all running containers on that node. Nothing is installed on the nodes or in your pods. It uses the same pipelines, index and dashboard as Windows and Docker.

It does not depend on Docker or on one Kubernetes distribution. It finds containers through the Linux kernel and the log links that kubelet creates in `/var/log/containers`.

**Status:** tested end to end on k3s 1.32 (containerd) with one real node, and with simulated data for several nodes. The agent ran as a DaemonSet pod with the permissions file below. It has **not** been run on Talos. Talos creates the same log links, but pilot it there first. EKS, AKS, GKE and OpenShift have not been tested either.

## What it needs

[`kubernetes/agent-permissions.yaml`](../kubernetes/agent-permissions.yaml) adds `hostPID`, `SYS_ADMIN` and `SYS_PTRACE` to the agent pod, which must run as root. **Together these give the agent pod close to full control of the node.** Get approval from whoever owns the cluster first.

- The agent's namespace must allow privileged pods. If yours blocks them, it needs the label `pod-security.kubernetes.io/enforce: privileged`.
- The OS chart needs `/etc/machine-id` mounted from the node. Elastic's standard manifest already does this.
- Nodes with AppArmor (often Ubuntu or Debian) may also need `appArmorProfile: {type: Unconfined}` on the agent container.
- Nodes with SELinux enforcing, such as OpenShift, may need a custom policy or a privileged container.
- Nodes where you cannot add permissions, such as EKS Fargate or GKE Autopilot, will not work.

## Set up Kubernetes

Follow this order. **If the pack runs before the permissions are in place, every package is later reported as newly installed.**

1. Apply the permissions, and wait for the agents to restart:

```bash
kubectl -n kube-system patch daemonset elastic-agent --patch-file kubernetes/agent-permissions.yaml
```

2. In **Osquery > Live queries**, run this on one node:

```sql
WITH logs AS (SELECT regex_match(filename, '^([^_]+)_([^_]+)_(.+)-([0-9a-f]{64})\.log$', 1) AS pod, regex_match(filename, '^([^_]+)_([^_]+)_(.+)-([0-9a-f]{64})\.log$', 2) AS ns, regex_match(filename, '^([^_]+)_([^_]+)_(.+)-([0-9a-f]{64})\.log$', 3) AS ctr, regex_match(filename, '^([^_]+)_([^_]+)_(.+)-([0-9a-f]{64})\.log$', 4) AS id FROM file WHERE directory = '/var/log/containers'), procs AS (SELECT regex_match(cgroup_path, '([0-9a-f]{64})', 1) AS id, MIN(pid) AS pid FROM processes WHERE cgroup_path LIKE '%kubepods%' GROUP BY 1), boxes AS (SELECT p.pid, l.ns, l.ctr, COALESCE(regex_match(l.pod, '^(.+)-[bcdfghjklmnpqrstvwxz2456789]{6,10}-[bcdfghjklmnpqrstvwxz2456789]{5}$', 1), regex_match(l.pod, '^(.+)-[0-9]{8,10}-[bcdfghjklmnpqrstvwxz2456789]{5}$', 1), regex_match(l.pod, '^(.+)-[bcdfghjklmnpqrstvwxz2456789]{5}$', 1), regex_match(l.pod, '^(.+)-[0-9]+$', 1), l.pod) AS app FROM procs p JOIN logs l ON l.id = p.id) SELECT b.ns AS namespace, b.app AS workload, b.ctr AS container, (SELECT COUNT(*) FROM deb_packages d WHERE d.pid_with_namespace = b.pid) + (SELECT COUNT(*) FROM rpm_packages r WHERE r.pid_with_namespace = b.pid) AS packages FROM boxes b;
```

   You should see your workloads with a package count. **An empty result means the permissions are not working**, even though Fleet shows the agent as healthy. A count of 0 means the container has no deb or rpm database.

3. Grant the reroute permission on the agents' policy ([step 3](../README.md#3-grant-the-reroute-permission)).

Then either do steps 4 and 5 by hand, or let the [optional script](../README.md#option-b-the-script) send the same requests: `.\setup.ps1 -Target Kubernetes -PermissionsChecked`, with the same other parameters.

4. Run requests 1 to 8 in [`console/setup.txt`](../console/setup.txt). If you set up Windows or Docker with an earlier version, run only requests 2 and 5 again.
5. Run [`console/kubernetes-setup.txt`](../console/kubernetes-setup.txt), replacing `YOUR_AGENT_POLICY_ID` first.

Use a separate agent policy with its own **namespace** for each cluster. Otherwise workloads with the same name in two clusters are treated as one.

## How changes are found

`container.name` is `namespace/workload/container`, for example `shop/web/nginx`. The workload is the pod name without its random ending.

Versions are compared across the whole cluster, not per node. Changes within an hour of the first one are treated as one:

| What happened | Recorded as |
|---|---|
| New image with a newer package | One `package_updated` per changed package, however many replicas |
| Pod restarts or moves to another node | Nothing |
| Workload deleted or scaled to zero | `package_removed` |
| New workload | `package_installed` |

If a pod moves, a `package_removed` or `package_updated` event can appear for up to about 20 minutes, until the other node reports. It is then corrected in place. Take this into account in alerts.

## Find Kubernetes data

| To see | Filter |
|---|---|
| Kubernetes packages only | `orchestrator.type : "kubernetes"` |
| One Kubernetes namespace | `orchestrator.namespace : "shop"` |
| Containers that could not be read, in `logs-osquery_manager.result-*` | `tags : "kubernetes-packages-not-readable"` |

For what is running now, use this over the last 13 hours instead of the query in [Using the data](../README.md#using-the-data):

```esql
FROM logs-system_audit.package-*
| WHERE orchestrator.type == "kubernetes" AND event.action != "package_removed"
| STATS last_seen = MAX(@timestamp), nodes = COUNT_DISTINCT(agent.id) BY container.name, package.name, package.version
| SORT container.name, package.name
```

It can include versions that were replaced within that time.

## Kubernetes limits

- **Alpine and distroless containers cannot be read.** They are listed every 12 hours under the tag above.
- **The image name, pod name and container ID are not collected.**
- **The operating system shown** is that of the agent's own image, not of the node or the container.
- **CronJob pods** are in the 12-hour inventory only if they are running at that moment. Their changes are not tracked.
- **Short-lived pods** that start and stop between checks (every 15 minutes) are missed.
- **An upgrade rolled back within an hour** leaves no event.
- **Pods named by hand** that end in a dash and a number are grouped under the name without it.
- **Only deb and rpm packages** are collected, not libraries from npm, pip or similar.
