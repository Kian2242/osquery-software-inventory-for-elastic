[Back to the README](../README.md)

# Docker containers

The Docker pack runs on the **Docker host** and reads the package databases of running Linux containers. It uses the same pipelines, index and dashboard as Windows.

A container is identified by host and container name. Replacing `web` with a newer image therefore shows `package_updated` for the packages that changed, and nothing for the rest.

## Set up Docker

1. Install Elastic Agent directly on the Docker host, running as root. Add Osquery Manager to its policy.
2. In **Osquery > Live queries**, run this on one Docker host and check the result:

```sql
SELECT ltrim(c.name, '/') AS container_name, c.id AS container_id, c.image AS container_image, d.name, d.version, '' AS release, d.arch, 'dpkg' AS type, d.size * 1024 AS size, NULL AS installed FROM docker_containers c JOIN deb_packages d ON d.pid_with_namespace = c.pid WHERE c.pid > 0 AND d.status NOT LIKE 'deinstall ok%' UNION ALL SELECT ltrim(c.name, '/') AS container_name, c.id AS container_id, c.image AS container_image, r.name, r.version, r.release, r.arch, 'rpm' AS type, r.size, strftime('%Y-%m-%dT%H:%M:%SZ', r.install_time, 'unixepoch') AS installed FROM docker_containers c JOIN rpm_packages r ON r.pid_with_namespace = c.pid WHERE c.pid > 0;
```

3. Grant the reroute permission on that policy ([step 3](../README.md#3-grant-the-reroute-permission)).

Then either do steps 4 and 5 by hand, or let the [optional script](../README.md#option-b-the-script) send the same requests: `.\setup.ps1 -Target Docker`, with the same other parameters.

4. Run requests 1 to 8 in [`console/setup.txt`](../console/setup.txt). If you set up Windows with an earlier version, run only requests 2 and 5 again. Windows collection keeps working as before, and request 5 also fixes removed software staying listed in the optional current software index.
5. Run [`console/docker-setup.txt`](../console/docker-setup.txt), replacing `YOUR_AGENT_POLICY_ID` first.

To collect the Docker host's own packages, add the System Audit integration to the same policy.

## Find Docker data

| To see | Filter |
|---|---|
| Container packages only | `container.name : *` |
| Host packages only | `not container.name : *` |
| Containers that could not be read, in `logs-osquery_manager.result-*` | `tags : "docker-packages-not-readable"` |

**The System Audit dashboard adds container packages to the Docker host's totals.** Use the filters above to separate them.

## Docker limits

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
