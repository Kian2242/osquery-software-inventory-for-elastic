# Windows software auditing in Elastic, in System Audit format

Elastic's System Audit integration records installed software on Linux and macOS, but its collector does not run on Windows. This setup uses Osquery Manager to collect the same information from Windows, and stores it so that the System Audit dashboards and searches include it.

**Status:** tested on Elastic 9.5.7 with System Audit 1.11.2 and Osquery Manager 1.37.0, using a Linux agent and simulated Windows data. Not yet tested on a real Windows host. Pilot it on one PC first.

## Contents

| File | Purpose |
|---|---|
| `console/setup.txt` | All setup requests, in order |
| `console/uninstall.txt` | Removes the setup |
| `console/optional-current-software.txt` | Optional: an index of what is installed now |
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

Osquery checks for changes every 2 minutes, and the transform adds 1 to 3 minutes. Unchanged software is not sent again between inventories. A batch the agent re-sends is not stored twice.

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

1. Wait about 5 minutes, then search `logs-*` in **Discover**:

       data_stream.dataset : "system_audit.package" and host.os.type : "windows"

   You should see `existing_package` documents.
2. Install an older version of a machine-wide program, upgrade it, then remove it. Wait about 5 minutes after each step. You should see `package_installed`, `package_updated` and `package_removed`. Use a program whose name does not contain its version.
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
| INLINE STATS latest = MAX(@timestamp) BY host.id, package.name
| WHERE @timestamp == latest AND event.action != "package_removed"
| STATS last_seen = MAX(@timestamp) BY host.name, package.name, package.version
| SORT host.name, package.name
```

If you need that list often, or want alerts on it, use `console/optional-current-software.txt`.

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
| Inventory arrives but changes do not | The transform `system-audit-osquery-changes` is started and healthy, in **Stack Management > Transforms** |
| Inventory documents stay in the Osquery results index | `error.message` and `tags` on those documents |

## Making changes

- **Pipelines:** edit `console/setup.txt` and run requests 2 and 5 again.
- **Transform:** run the first two requests in `console/uninstall.txt`, then requests 7 and 8 in `console/setup.txt`.
- **Pack:** edit it in **Osquery > Packs**, and make the same change in `console/setup.txt`. Changing a query makes each host send its full software list once, as `existing_package`.

## Uninstall

Delete the `windows-system-audit` pack in **Osquery > Packs**, then follow `console/uninstall.txt`. You can then remove the reroute permission from each policy.
