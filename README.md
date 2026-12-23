# Osquery software inventory for Elastic

Osquery packs for Windows, Docker and Kubernetes that work with Elastic Agent. They list installed software, record every install, update and removal, and show it all in Elastic's own System Audit dashboard.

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

It does **not** look up vulnerabilities (CVEs), or read packages in Alpine and distroless containers. See the limits for [Windows](#limits-and-differences-from-system-audit) and [Kubernetes](docs/kubernetes.md#kubernetes-limits).

## Get started

| To set up | Go to |
|---|---|
| Windows | [Before you start](#before-you-start), then [Setup](#setup) |
| Docker | [docs/docker.md](docs/docker.md) |
| Kubernetes | [docs/kubernetes.md](docs/kubernetes.md) |
| Any of them, with screenshots | [`setup-guide.pdf`](setup-guide.pdf) |

Tested on Elastic 9.5.7 with System Audit 1.11.2 and Osquery Manager 1.37.0. Pilot each pack on one machine or node before rolling it out. This is a community project, not an Elastic product. See [Trademarks](#trademarks).

## Contents

| File | Purpose |
|---|---|
| `console/setup.txt` | All setup requests, in order |
| `setup.ps1` | Optional: sends those requests for you |
| `console/docker-setup.txt` | Adds the Docker pack |
| `console/kubernetes-setup.txt` | Adds the Kubernetes pack |
| `kubernetes/agent-permissions.yaml` | Permissions the Kubernetes agents need |
| `console/uninstall.txt` | Removes the setup |
| `console/optional-current-software.txt` | Optional: an index of what is installed now |
| `setup-guide.pdf` | Step-by-step screenshots of the Windows, Docker and Kubernetes setup, with results |
| `docs/` | Docker and Kubernetes setup and limits |
| `images/` | Test screenshots |
| `tests/` | Check for `setup.ps1` |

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

Both options send the same requests. The script is a convenience, and nothing depends on it.

#### Option A: by hand

You see and run every request yourself, and no script or API key is needed. Paste `console/setup.txt` into **Dev Tools > Console** and run the requests one at a time.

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

#### Option B: the script

`setup.ps1` runs in Windows PowerShell 5.1 or PowerShell 7, from any computer that can reach Elasticsearch and Kibana. It sends the requests in `console/setup.txt`, so that file shows you exactly what will be created. It has no dependencies and downloads nothing.

It checks your setup before changing anything. It stops if Osquery Manager or the reroute permission is missing, or if you already have your own `logs-osquery_manager.result@custom` pipeline. It never edits your agent policies.

You need an encoded API key for a user who can do what is listed in [Before you start](#before-you-start). The script asks for it, and does not save it. Start with `-WhatIf`, which only lists the changes:

```powershell
.\setup.ps1 -Target Windows -PolicyId YOUR_AGENT_POLICY_ID -ElasticsearchUrl https://your-elasticsearch:9200 -KibanaUrl https://your-kibana:5601 -WhatIf
```

If the list looks right, run it again without `-WhatIf`. If Windows blocks the script because it was downloaded, read it, then run `Unblock-File .\setup.ps1`.

**Status:** tested with PowerShell 7.7 against a real, single-node Elastic 9.5.7 for Windows, Docker and Kubernetes. It created exactly what is in `console/*.txt`. Not yet tested: Windows PowerShell 5.1 against a real cluster (simulated only, with `tests/test_setup.py`), real agents after a scripted setup, Elastic Cloud, other Elastic versions, and the minimum API key permissions.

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

Run the setup requests or the script only once, not once per policy.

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
| Kubernetes agents are healthy but send nothing | The agent pod's permissions. Run the check in [Set up Kubernetes](docs/kubernetes.md#set-up-kubernetes) |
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

## License

[MIT](LICENSE)

## Trademarks

This project is not affiliated with, sponsored by or endorsed by Elastic.

Elastic is a trademark of elasticsearch B.V. Elasticsearch and Kibana are trademarks of elasticsearch B.V., registered in the U.S. and in other countries. All other names belong to their respective owners.
