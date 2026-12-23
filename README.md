# Elastic software inventory for Windows, Docker and Kubernetes

Osquery packs for Elastic Agent that list installed software, record every install, update and removal, and show it all in Elastic's own System Audit dashboard.

![System Audit dashboard showing Kubernetes packages and changes](images/dashboard-kubernetes.png)

## The problem it fixes

Elastic's **System Audit** integration tracks installed packages, but its collector does not run on Windows and cannot see inside containers. That leaves you unable to answer questions like these in Kibana:

- Which PCs still have the vulnerable version of this program?
- When was this software installed, updated or removed, and on which machine?
- Which containers are running an old version of OpenSSL?

Osquery can read this data, but its results land in a separate index, in a different format, and an upgrade shows up as an unrelated removal and install.

## What it does

| | Reads | Status |
|---|---|---|
| **Windows** | Installed programs, from the registry | Working on real Windows |
| **Docker** | deb and rpm packages in running containers | Tested with real containers |
| **Kubernetes** | deb and rpm packages in running pods | Tested on a one-node k3s cluster. Not yet tested on Talos, EKS, AKS, GKE or OpenShift |

- **Uses what you already have:** Elastic Agent, Fleet, Osquery Manager and the System Audit dashboard. There is no extra agent and no new dashboard.
- **Shows upgrades as upgrades:** one `package_updated` event instead of a removal and an install.
- **Avoids duplicates:** changes are checked every 15 minutes, and the full list is sent every 12 hours.
- **Follows Kubernetes workloads:** a pod that restarts or moves to another node is not reported as a change.

It does **not** look up vulnerabilities (CVEs), or read packages in Alpine and distroless containers. See the limits for [Windows](#limits-and-differences-from-system-audit) and [Kubernetes](#kubernetes-limits).

## Get started

| To set up | Go to |
|---|---|
| Windows | [Before you start](#before-you-start), then [Setup](#setup) |
| Docker | [Docker containers](#docker-containers) |
| Kubernetes | [Kubernetes containers](#kubernetes-containers) |
| Any of them, with screenshots | [`setup-guide.pdf`](setup-guide.pdf) |

Tested on Elastic 9.5.7 with System Audit 1.11.2 and Osquery Manager 1.37.0. Pilot each pack on one machine or node before rolling it out. This is a community project, not an Elastic product.

## Contents

| File | Purpose |
|---|---|
| `console/setup.txt` | All setup requests, in order |
| `console/docker-setup.txt` | Adds the Docker pack |
| `console/kubernetes-setup.txt` | Adds the Kubernetes pack |
| `kubernetes/agent-permissions.yaml` | Permissions the Kubernetes agents need |
| `console/uninstall.txt` | Removes the setup |
| `console/optional-current-software.txt` | Optional: an index of what is installed now |
| `setup-guide.pdf` | Step-by-step screenshots of the Windows, Docker and Kubernetes setup, with results |
| `images/` | Test screenshots |

## How it works

    Windows PC: Osquery pack "windows-system-audit"
      reads the uninstall registry keys, maps to ECS, tags "osquery-system-audit"
        |
    logs-osquery_manager.result@custom       checks the tag
        |
    system-audit-osquery                     converts to System Audit format
        |
        +-- full inventory --> rerouted to logs-system_audit.package-<namespace>
        |
        +-- changes --> kept in logs-osquery_manager.result-*
                          |
                        transform system-audit-osquery-changes
                          |  pairs old and new versions
                        logs-system_audit_osquery_changes
                          alias: logs-system_audit.package-osquery

Searches on `logs-system_audit.package-*` include both destinations. Untagged Osquery results are not touched.

| What happened | `event.kind` | `event.action` |
|---|---|---|
| First run, and the full inventory every 12 hours | `state` | `existing_package` |
| New program | `event` | `package_installed` |
| Same program name, different version | `event` | `package_updated` |
| Program gone | `event` | `package_removed` |

Osquery checks for changes every 15 minutes, and the transform adds 1 to 3 minutes. Software installed and removed between two checks is not recorded, and two upgrades between checks show as one. Unchanged software is not sent again between inventories. A batch the agent re-sends is not stored twice.

## Before you start

- Elastic Agent runs as administrator on the Windows hosts.
- You can manage Fleet, Osquery, ingest pipelines, indices and transforms.
- The cluster has a node with the `transform` role.
- System Audit is **not** in any agent policy that contains Windows hosts. Its collector fails there.

## Setup

### 1. Prepare a pilot policy

In **Fleet > Agent policies**, create or open a policy that contains only one pilot PC. Add **Osquery Manager** to it.

### 2. Test the query

In **Osquery > Live queries**, run this on the pilot PC and compare the result with its installed programs list. Stop here if it returns an error or nothing.

```sql
SELECT name, COALESCE(version, '') AS version, arch, CASE WHEN MAX(msi) = '1' THEN 'msi' ELSE 'exe' END AS type, MAX(comments) AS summary, MAX(url) AS url, MAX(CAST(size_kb AS INTEGER)) * 1024 AS size, CASE WHEN MAX(install_date) GLOB '[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]' THEN substr(MAX(install_date), 1, 4) || '-' || substr(MAX(install_date), 5, 2) || '-' || substr(MAX(install_date), 7, 2) END AS installed FROM (SELECT key, 'x86_64' AS arch, MAX(CASE WHEN name = 'DisplayName' THEN data END) AS name, MAX(CASE WHEN name = 'DisplayVersion' THEN data END) AS version, MAX(CASE WHEN name = 'URLInfoAbout' THEN data END) AS url, MAX(CASE WHEN name = 'InstallDate' THEN data END) AS install_date, MAX(CASE WHEN name = 'EstimatedSize' THEN data END) AS size_kb, MAX(CASE WHEN name = 'Comments' THEN data END) AS comments, MAX(CASE WHEN name = 'WindowsInstaller' THEN data END) AS msi FROM registry WHERE key LIKE 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\%' GROUP BY key UNION ALL SELECT key, 'x86' AS arch, MAX(CASE WHEN name = 'DisplayName' THEN data END) AS name, MAX(CASE WHEN name = 'DisplayVersion' THEN data END) AS version, MAX(CASE WHEN name = 'URLInfoAbout' THEN data END) AS url, MAX(CASE WHEN name = 'InstallDate' THEN data END) AS install_date, MAX(CASE WHEN name = 'EstimatedSize' THEN data END) AS size_kb, MAX(CASE WHEN name = 'Comments' THEN data END) AS comments, MAX(CASE WHEN name = 'WindowsInstaller' THEN data END) AS msi FROM registry WHERE key LIKE 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\%' GROUP BY key) WHERE name IS NOT NULL AND name <> '' GROUP BY name, version, arch;
```

### 3. Grant the reroute permission

**Do this before creating the pack.** Without it, Elasticsearch rejects the inventory documents and they are lost.

1. In the pilot policy, edit **Osquery Manager**.
2. Open **Advanced options**.
3. Under **Add a reroute processor permission**, enter `logs-system_audit.package-*` and press Enter.
4. Save, then wait until Fleet shows the PC as healthy and on the latest policy revision.

### 4. Run the setup requests

Paste `console/setup.txt` into **Dev Tools > Console** and run the requests one at a time.

| Request | What it does | Note |
|---|---|---|
| 1 | Installs System Audit's assets | Skip if System Audit is already installed |
| 2 | Creates the conversion pipeline | |
| 3 | Checks for an existing Osquery custom pipeline | A 404 is normal |
| 4 | Hooks the conversion pipeline in | If request 3 returned a pipeline, add this step to it instead. Running request 4 would replace it |
| 5 | Creates the change events pipeline | |
| 6 | Creates the change events index and alias | |
| 7 | Creates the transform | |
| 8 | Starts the transform | |
| 9 | Creates the pack and starts collection | Replace `YOUR_AGENT_POLICY_ID` first. The ID is in the policy page's URL |

### 5. Check that it works

1. Wait about 20 minutes, then search `logs-*` in **Discover**:

       data_stream.dataset : "system_audit.package" and host.os.type : "windows"

   You should see `existing_package` documents.
2. Install an older version of a machine-wide program, upgrade it, then remove it. Wait about 20 minutes after each step. You should see `package_installed`, `package_updated` and `package_removed`. Use a program whose name does not contain its version.
3. Open the **[System Audit] Package Dashboard**, set it to **Last 24 hours**, and filter on `host.os.type : "windows"`.

Leave the pack running on the pilot PC for a day and check its performance before rolling out.

### 6. Roll out

For each additional Windows policy, in this order:

1. Add Osquery Manager.
2. Grant the reroute permission (step 3).
3. Edit the `windows-system-audit` pack in **Osquery > Packs** and add the policy.

Run the setup requests only once, not once per policy.

## Using the data

Existing alerts and searches on `logs-system_audit.package-*` will start to match Windows software. Add `host.os.type : "linux"` to any that should not.

The dashboard's **Package Count** counts everything seen in the time range, including old versions and removed software. To list what is installed now, run this in Discover over the last 7 days:

```esql
FROM logs-system_audit.package-*
| EVAL container = COALESCE(container.name, "")
| INLINE STATS latest = MAX(@timestamp) BY host.id, container, package.name
| WHERE @timestamp == latest AND event.action != "package_removed"
| STATS last_seen = MAX(@timestamp) BY host.name, container, package.name, package.version
| SORT host.name, container, package.name
```

`container` is empty for software installed on the host itself.

If you need that list often, or want alerts on it, use `console/optional-current-software.txt`. If you installed that index before Docker support was added, stop and delete the `system-audit-current-software` transform and its index, then run the file again.

## Docker containers

The Docker pack runs on the **Docker host** and reads the package databases of running Linux containers. It uses the same pipelines, index and dashboard as Windows.

A container is identified by host and container name. Replacing `web` with a newer image therefore shows `package_updated` for the packages that changed, and nothing for the rest.

### Set up Docker

1. Install Elastic Agent directly on the Docker host, running as root. Add Osquery Manager to its policy.
2. In **Osquery > Live queries**, run this on one Docker host and check the result:

```sql
SELECT ltrim(c.name, '/') AS container_name, c.id AS container_id, c.image AS container_image, d.name, d.version, '' AS release, d.arch, 'dpkg' AS type, d.size * 1024 AS size, NULL AS installed FROM docker_containers c JOIN deb_packages d ON d.pid_with_namespace = c.pid WHERE c.pid > 0 AND d.status NOT LIKE 'deinstall ok%' UNION ALL SELECT ltrim(c.name, '/') AS container_name, c.id AS container_id, c.image AS container_image, r.name, r.version, r.release, r.arch, 'rpm' AS type, r.size, strftime('%Y-%m-%dT%H:%M:%SZ', r.install_time, 'unixepoch') AS installed FROM docker_containers c JOIN rpm_packages r ON r.pid_with_namespace = c.pid WHERE c.pid > 0;
```

3. Grant the reroute permission on that policy ([step 3](#3-grant-the-reroute-permission)).
4. Run requests 1 to 8 in `console/setup.txt`. If you set up Windows with an earlier version, run only requests 2 and 5 again. Windows collection keeps working as before, and request 5 also fixes removed software staying listed in the optional current software index.
5. Run `console/docker-setup.txt`, replacing `YOUR_AGENT_POLICY_ID` first.

To collect the Docker host's own packages, add the System Audit integration to the same policy.

### Find Docker data

| To see | Filter |
|---|---|
| Container packages only | `container.name : *` |
| Host packages only | `not container.name : *` |
| Containers that could not be read, in `logs-osquery_manager.result-*` | `tags : "docker-packages-not-readable"` |

**The System Audit dashboard adds container packages to the Docker host's totals.** Use the filters above to separate them.

### Docker limits

- **Alpine and distroless containers cannot be read.** They are listed every 12 hours under the tag above, so check it before treating a container as covered.
- **Starting or stopping a container** records all its packages as `package_installed` or `package_removed`. Take this into account in alerts. The same happens to every container if Docker is down during a check.
- **Changing container names** are treated as different containers, so upgrades show as removals and installs. This affects containers started without `--name`, and Docker Swarm tasks.
- **Containers that stop between checks** (every 15 minutes) can be missed.
- **Only deb and rpm packages** are collected, not libraries from npm, pip or similar.
- **`container.image.name`** becomes a `sha256:` ID if the tag is moved to another image while the container is running.
- **Install date** is recorded for rpm packages only. In a container it is when the image was built.
- **Entity ID** also includes the container name, so the same package in two containers has two IDs.
- **The agent log** repeats `Failed to open the dpkg database` for distroless containers. This is expected.
- Windows containers and Podman have not been tested.

## Kubernetes containers

The Kubernetes pack runs in the Elastic Agent DaemonSet, one agent per node, and reads the package databases of all running containers on that node. Nothing is installed on the nodes or in your pods. It uses the same pipelines, index and dashboard as Windows and Docker.

It does not depend on Docker or on one Kubernetes distribution. It finds containers through the Linux kernel and the log links that kubelet creates in `/var/log/containers`.

**Status:** tested end to end on k3s 1.32 (containerd) with one real node, and with simulated data for several nodes. The agent ran as a DaemonSet pod with the permissions file below. It has **not** been run on Talos. Talos creates the same log links, but pilot it there first. EKS, AKS, GKE and OpenShift have not been tested either.

### What it needs

`kubernetes/agent-permissions.yaml` adds `hostPID`, `SYS_ADMIN` and `SYS_PTRACE` to the agent pod, which must run as root. **Together these give the agent pod close to full control of the node.** Get approval from whoever owns the cluster first.

- The agent's namespace must allow privileged pods. If yours blocks them, it needs the label `pod-security.kubernetes.io/enforce: privileged`.
- The OS chart needs `/etc/machine-id` mounted from the node. Elastic's standard manifest already does this.
- Nodes with AppArmor (often Ubuntu or Debian) may also need `appArmorProfile: {type: Unconfined}` on the agent container.
- Nodes with SELinux enforcing, such as OpenShift, may need a custom policy or a privileged container.
- Nodes where you cannot add permissions, such as EKS Fargate or GKE Autopilot, will not work.

### Set up Kubernetes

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

3. Grant the reroute permission on the agents' policy ([step 3](#3-grant-the-reroute-permission)).
4. Run requests 1 to 8 in `console/setup.txt`. If you set up Windows or Docker with an earlier version, run only requests 2 and 5 again.
5. Run `console/kubernetes-setup.txt`, replacing `YOUR_AGENT_POLICY_ID` first.

Use a separate agent policy with its own **namespace** for each cluster. Otherwise workloads with the same name in two clusters are treated as one.

### How changes are found

`container.name` is `namespace/workload/container`, for example `shop/web/nginx`. The workload is the pod name without its random ending.

Versions are compared across the whole cluster, not per node. Changes within an hour of the first one are treated as one:

| What happened | Recorded as |
|---|---|
| New image with a newer package | One `package_updated` per changed package, however many replicas |
| Pod restarts or moves to another node | Nothing |
| Workload deleted or scaled to zero | `package_removed` |
| New workload | `package_installed` |

If a pod moves, a `package_removed` or `package_updated` event can appear for up to about 20 minutes, until the other node reports. It is then corrected in place. Take this into account in alerts.

### Find Kubernetes data

| To see | Filter |
|---|---|
| Kubernetes packages only | `orchestrator.type : "kubernetes"` |
| One Kubernetes namespace | `orchestrator.namespace : "shop"` |
| Containers that could not be read, in `logs-osquery_manager.result-*` | `tags : "kubernetes-packages-not-readable"` |

For what is running now, use this over the last 13 hours instead of the query in [Using the data](#using-the-data):

```esql
FROM logs-system_audit.package-*
| WHERE orchestrator.type == "kubernetes" AND event.action != "package_removed"
| STATS last_seen = MAX(@timestamp), nodes = COUNT_DISTINCT(agent.id) BY container.name, package.name, package.version
| SORT container.name, package.name
```

It can include versions that were replaced within that time.

### Kubernetes limits

- **Alpine and distroless containers cannot be read.** They are listed every 12 hours under the tag above.
- **The image name, pod name and container ID are not collected.**
- **The operating system shown** is that of the agent's own image, not of the node or the container.
- **CronJob pods** are in the 12-hour inventory only if they are running at that moment. Their changes are not tracked.
- **Short-lived pods** that start and stop between checks (every 15 minutes) are missed.
- **An upgrade rolled back within an hour** leaves no event.
- **Pods named by hand** that end in a dash and a number are grouped under the name without it.
- **Only deb and rpm packages** are collected, not libraries from npm, pip or similar.

## Limits and differences from System Audit

- **Change events are in their own index**, described above. System Audit's retention settings do not apply to it, and nothing deletes old events.
- **Programs with the version in their name**, such as "7-Zip 24.08 (x64)", show an upgrade as a removal plus an install, because the name changes. System Audit's rule also matches on name, but this is more common on Windows.
- **Several versions of one program installed in the same check** become one event listing all the versions.
- **Per-user software** appears in the 12-hour inventory only, and only for users logged on at the time. Tracking its changes would report a false removal at every logoff.
- **Microsoft Store apps** are not collected.
- **Description** comes from the installer's comments, which are often blank.
- **Size** is in bytes.
- `agent.type` is `osquerybeat`, not `auditbeat`.

## Troubleshooting

| Problem | Check |
|---|---|
| No data at all | Step 3, then search the agent logs for `is unauthorized for API key` |
| Inventory arrives but changes do not | The transform `system-audit-osquery-changes` (Docker: `system-audit-osquery-docker-changes`, Kubernetes: `system-audit-osquery-kubernetes-changes`) is started and healthy, in **Stack Management > Transforms** |
| Kubernetes agents are healthy but send nothing | The agent pod's permissions. Run the check in [Set up Kubernetes](#set-up-kubernetes) |
| Inventory documents stay in the Osquery results index | `error.message` and `tags` on those documents |

## Making changes

- **Pipelines:** edit `console/setup.txt` and run requests 2 and 5 again.
- **Transform:** run request 3 in `console/uninstall.txt`, then requests 7 and 8 in `console/setup.txt`. For Docker, use request 1 in `console/uninstall.txt`, then requests 1 and 2 in `console/docker-setup.txt`. For Kubernetes, use request 2 in `console/uninstall.txt`, then requests 1 and 2 in `console/kubernetes-setup.txt`.
- **How often it checks:** in **Osquery > Packs**, edit the pack and turn on **Override pack schedule** for **every** query before you click **Update pack**. Set the changes query to `900` (15 minutes) and the others to `43200` (12 hours). If you change only one query, Kibana drops the others' intervals and they run every hour. Changing only the interval does not make hosts send their full list again.
- **Pack:** edit it in **Osquery > Packs**, and make the same change in its setup file. After a query change, a host may send its full list once. If names and versions are the same, no false install, update or removal events are recorded.

## Uninstall

To remove Docker only, delete the `docker-system-audit` pack and run request 1 in `console/uninstall.txt`. Leave the rest: the other packs use it. For Kubernetes only, do the same with the `kubernetes-system-audit` pack and request 2, then remove the extra permissions from the DaemonSet.

To remove everything:

Delete the `windows-system-audit`, `docker-system-audit` and `kubernetes-system-audit` packs in **Osquery > Packs**, then follow `console/uninstall.txt`. You can then remove the reroute permission from each policy.
