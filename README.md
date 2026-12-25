# weka-log-collector

A standalone diagnostic log collector for [Weka](https://www.weka.io/) clusters.

Drop a single binary on any Weka node and collect a compressed archive of logs and diagnostics — from one node or the entire cluster — in seconds. Works for both bare-metal/VM Weka clusters and **Weka-on-Kubernetes** deployments.

---

## Why this tool?

A single binary that collects exactly what you need from one node or the entire cluster — fast, flexible, and zero-dependency.

- **Profile-based collection** — gather only what's relevant: default, full, perf, NFS, S3, SMB-W, or all
- **Time-windowed collection** — `--start-time`/`--end-time` scope `journalctl`, `weka stats` (perf profile), and rotated log files (filtered by mtime); active log files are always collected in full. Defaults to the last 8h if not specified.
- **Full container log coverage** — all container log trees collected including rotated variants
- **Cluster-wide in one shot** — auto-deploys itself to each node via SCP, collects in parallel, merges into a single archive
- **Container-scoped collection** — target specific nodes by their Weka container ID (`--container-id`)
- **Trace collection** — bundle Weka traces alongside logs with `--collect-traces`; filter by container, slot, and other dimensions with `--trace-filter`
- **IP-based node discovery** — uses node IPs directly, no DNS required
- **Space-safe** — checks available disk before writing; warns if space is low
- **Upload to Weka Home** — use `--upload` to send the archive directly to Weka Home via the node's uploader daemon; or use `--output -` to stream to stdout
- **Bundle management** — list, remove, and clean up local bundles with `--list-bundles`, `--rm-bundle`, `--clean-bundles`
- **Extra commands** — extend collection with custom commands via `--extra-commands`
- **Kubernetes support** — first-class `k8s` subcommand for Weka-on-Kubernetes deployments

---

## Installation

```bash
git clone --depth=1 https://github.com/weka/weka-log-collector
```

> Use `--depth=1` to fetch only the latest commit (~15 MB). Without it the full binary history is downloaded (~200 MB).

To update on any node:

```bash
git pull
```

### Architecture

| Binary                          | Architecture  | Target                             |
|---------------------------------|---------------|------------------------------------|
| `weka-log-collector`            | Linux amd64   | Standard Weka nodes (x86_64)       |
| `weka-log-collector-arm64`      | Linux arm64   | ARM nodes (aarch64)                |
| `weka-log-collector-darwin`     | macOS amd64   | Intel Macs                         |
| `weka-log-collector-darwin-arm64` | macOS arm64 | Apple Silicon Macs (M-series)      |

All four binaries are included — `git pull` keeps them up to date automatically on any platform.

> The tool stores all files (archives, debug logs, the self-deployed binary) under `/opt/weka/weka-log-collector/`. This directory is created automatically on first use and on remote nodes during cluster-wide collection. `/opt/weka/` is used instead of `/tmp` to avoid `noexec` mount restrictions common on hardened systems.

### Tab completion

```bash
source <(./weka-log-collector --completion)
```

This also installs the completion script to `/etc/bash_completion.d/weka-log-collector` automatically, so future shell sessions pick it up without re-sourcing. Add the `source` line to your `.bashrc` for this session. Completes all flags, profile names, and common time values.

---

## Quick start

```bash
# Collect from local node only
weka-log-collector --local

# Collect from entire cluster (run from any backend node)
weka-log-collector

# Last 2 hours of journalctl, default profile
weka-log-collector --start-time -2h

# Specific incident window, all profiles
weka-log-collector --profile all --start-time 2026-03-20T14:00 --end-time 2026-03-20T16:00

# Collect logs + traces from all nodes for a 30-minute incident window
weka-log-collector --collect-traces --start-time 2026-03-20T14:00 --end-time 2026-03-20T14:30

# Collect from a Weka-on-Kubernetes cluster
weka-log-collector k8s --k8s-host jump.server.internal
```

---

## Usage

```
Usage: weka-log-collector [flags]
       weka-log-collector k8s [k8s-flags]

Flags:
  --local              Collect from local host only (no SSH, no cluster discovery)
  --profile            Collection profile: default|perf|nfs|s3|smbw|all  (default: default)
  --start-time         Start of time window (e.g. -2h, -30m, -1d, 2026-03-20T14:00 in local
                       time, or with a zone: 2026-03-20T14:00:00Z, 2026-03-20T16:00:00+02:00)
  --end-time           End of time window (default: now). In cluster mode the end is fixed
                       once at start and sent to every node as UTC, so all hosts use the
                       same window.
  --output             Output .tar.gz path (default: /opt/weka/weka-log-collector/bundles/<cluster>-weka-logs-<ts>.tar.gz). Use - for stdout.
  --host               Collect from this host by IP (repeatable; default: all cluster backends)
  --ssh-user           SSH username for connections to cluster nodes (default: current OS user)
  --container-id       Collect from specific container IDs (comma-separated or repeatable; e.g. --container-id 0,1 or --container-id 0 --container-id 1)
  --upload             Upload collected archive to Weka Home (requires 'weka cloud enable')
  --compression        Compression format: gzip|xz  (default: gzip; xz requires system xz binary, falls back to gzip if not found)
  --anonymize          Replace identifying values (hostnames, IPs, MACs, cluster name, AD domain) with placeholders. Mapping written next to the bundle as <bundle>.anonymization-key.json.
  --anonymize-key      Override path for the anonymization mapping JSON (default: alongside the bundle)
  --upload-file        Upload a specific file to Weka Home (must be under /opt/weka/weka-log-collector, ≤50 MB, .tar.gz/.tar.xz/.log/.txt/.json/.out)
  --collect-traces     Collect Weka kernel traces from each node using trace_extractor.
                       Requires --start-time. Time window must be ≤ 1 hour. Skipped with
                       a message if the window is too large or --start-time is not given.
  --trace-filter EXPR  Trace filter expression (repeatable; default: --all).
                       e.g. --trace-filter "container=drives0 and slot=1"
                       Multiple --trace-filter flags are OR'd together by trace_extractor.
  --trace-extractor-path PATH
                       Override path to the trace_extractor binary. By default the tool
                       looks alongside itself (trace_extractor-amd64, or trace_extractor-arm64
                       on aarch64, then trace_extractor), then in PATH, then at
                       /opt/weka/weka-log-collector/trace_extractor.
                       The window is passed as RFC3339 (2026-03-20T14:00:00+02:00), so
                       an override must be a trace_extractor that accepts zoned times
                       (the bundled build does).
  --trace-timeout DURATION
                       Maximum trace_extractor run time per node (default: 15m). Each
                       node's outcome (status, shard count, unparsed files skipped) is
                       recorded in collection_manifest.json ("traces"), summarised in
                       cluster_summary.json and printed at the end of the run (with
                       --upload: one line per node as it finishes, no summary file); the
                       extractor's full output is in hosts/<host>/traces/extractor.log.
                       In cluster mode without --upload each node's time limit grows by
                       --trace-timeout, plus as long again (at least 10m) for streaming
                       the traces back; a node still running at the limit is killed and
                       reported as failed. Maximum 24h.
  --clients            Include client nodes in cluster collection (default: backends only)
  --clients-only       Collect from client nodes only (skip backends)
  --extra-commands     Run extra commands from /opt/weka/weka-log-collector/extra-commands
  --cmd-timeout        Time limit per command (default: 120s); the command and everything it started are stopped
  --cluster-cmd-workers  Max parallel non-stats cluster-wide weka commands, 1–16 (default: 8; weka stats are always capped at 2 regardless)
  --verbose            Print detailed progress for every file and command
  --version            Print version and exit
  --completion         Print bash completion script to stdout (also installs to /etc/bash_completion.d/)

Bundle management:
  --list-bundles       List bundles across all cluster nodes (or just this node with --local)
  --rm-bundle          Remove a specific bundle (filename or full path)
  --clean-bundles      Remove all bundles on all cluster nodes (or just this node with --local)
```

### Examples

```bash
# Local only, S3 profile, last 4 hours
weka-log-collector --local --profile s3 --start-time -4h

# Entire cluster, all profiles
weka-log-collector --profile all

# Specific container IDs (comma-separated or repeatable)
weka-log-collector --container-id 36,171 --start-time -2h

# Upload to Weka Home after collecting
weka-log-collector --start-time -2h --upload

# Backends and clients
weka-log-collector --clients --start-time -2h

# Specific hosts by IP
weka-log-collector --host 10.0.0.1 --host 10.0.0.2

# Stream to stdout
weka-log-collector --local --output - | ssh admin@bastion "cat > /data/weka-logs.tar.gz"

# Run extra commands from /opt/weka/weka-log-collector/extra-commands
weka-log-collector --extra-commands --start-time -2h

# List collected bundles across all cluster nodes
weka-log-collector --list-bundles

# List bundles on local node only
weka-log-collector --list-bundles --local

# Upload a previously collected archive to Weka Home
weka-log-collector --upload-file weka-logs-2026-04-20.tar.gz
```

---

## Collection profiles

| Profile | What's included |
|---------|----------------|
| `default` | Weka CLI status, events, cfgdump, hw info, system info, NIC/OFED/routing, all logs + journalctl |
| `perf` | + performance stats (CPU, SSD, ops, network, JRPC, latency) |
| `nfs` | + NFS/Ganesha commands and ganesha container logs |
| `s3` | + S3/envoy commands and S3 container logs |
| `smbw` | + SMB-W commands and smbw/pacemaker/corosync logs |
| `all` | Everything from all profiles combined |

> **All profiles default to the last 8h.** `--start-time`/`--end-time` scope journalctl, `weka stats` (perf profile), and rotated log files (filtered by mtime). For longer windows, pass `--start-time -24h`, `-7d`, etc.

> NIC/OFED/routing info (`lshw`, `ofed_info`, `lsmod`, `modinfo`, `ip rule`, `ip neighbor`, `rp_filter`) is always collected on every node — backends and clients alike.

---

## What gets collected

**System commands** — uname, os-release, uptime, free, lscpu, ip addr/route/rule/neighbor, netstat, ps, df, lspci, lsblk, sysctl -a, dmesg, journalctl (weka-agent + time-windowed full journal), lshw (network), ofed_info, lsmod, modinfo (mlx5_core, ice), rp_filter, ethtool (all physical interfaces)

**Weka traces** (with `--collect-traces`) — per-node trace archives produced by `trace_extractor`, stored under `hosts/<hostname>/traces/` in the bundle

**Clock sync** — timedatectl, timedatectl show-timesync, systemd-timesyncd status, chronyc tracking/sources, chronyd status, ntpd status, ptp4l/phc2sys status — whichever sync daemon is present on each node

**Weka CLI commands** — weka status, alerts, cluster topology (`weka cluster container|process|drive|bucket -v`, so fencing/join-reject reasons, drive serial/firmware and bucket fill level are included), filesystems, snapshots, debug traces, local container resources, and profile-specific commands (events, cfgdump, perf stats, NFS/S3/SMB-W commands)

**Weka events** — `weka_events_major.txt` (major and above) and `weka_events_warning.txt` (warning and above), both scoped to the collection window (`--start-time`/`--end-time` as relative offsets) and asking for up to 100000 events instead of the CLI default of the 50 newest

**System log files** — `/var/log/messages*`, `secure*`, `cron*`, `syslog*`, `kern.log*`, `audit/audit.log*`, `cloud-init*`, `dnf/yum.log*` — active files always; rotated variants kept only when their mtime falls inside the time window

> **Compressed logs:** a `.gz` is unpacked in memory, so that its text can be redacted, and stored without the `.gz` suffix (as `.unpacked` if a file with that name exists too). Of a damaged one the readable part is kept, and of a very large one the first 512 MB. Logs compressed with xz, zstd or bzip2 are **not collected**, because the tool cannot unpack and redact them; copy them by hand if you need them. Each case is a warning in the run and an entry in `collection_manifest.json`.

**Weka container logs** — full `/opt/weka/logs/` tree: syslog, output, events, shelld, trace-server, nginx, supervisord, pacemaker, corosync, pcsd, wtracer — all containers; rotated variants windowed by mtime

**Vendor/driver logs** — `/var/log/mlnx/*.log*`, Weka kernel driver build logs

Every host directory includes a `collection_manifest.json` with counts of commands run, files collected, and any failures. See [Exit codes and gaps in a bundle](#exit-codes-and-gaps-in-a-bundle) for the fields that say what is missing.

WEKA commands need a login (`weka user login`, as root if you use `sudo`). The tool asks for it once, with `weka status`. Without a login, or if WEKA is down on the host, it runs only what works without the cluster (the version commands, cfgdump and the `weka local` commands of the default profile), says so, and collects everything else as usual.

The journal is collected for the time window. If it starts later than the window, or has no entries for it, the run prints a warning with the time of its oldest entry.

> Commands that are expected to fail on some distros or node types (e.g. `chronyc` on systems using ntpd, `ofed_info` on nodes without OFED) are automatically excluded from the failure count so the manifest accurately reflects real problems.

---

## Cluster-wide collection

When run without `--local`, the tool:
1. Discovers all backend node IPs via `weka cluster container --output id,ips,mode`
2. Auto-deploys itself via `scp` to `/opt/weka/weka-log-collector/` on each node
3. SSHs to each node in parallel and runs collection
4. Cleans up the temporary binary after collection
5. Merges all host archives into a single `.tar.gz`

Use `--container-id` to scope to specific nodes, `--clients` to include client nodes alongside backends, or `--clients-only` to collect from client nodes only.

> **Note:** `--clients` and `--clients-only` can significantly increase collection size — each client host adds roughly the same log volume as a backend. Only use it when investigating a client-side issue (e.g. Kubernetes/CSI clients, NFS/SMB clients). For most support cases, leave it off.

> **Failed hosts:** every discovered host is listed in the bundle. A host that could not be deployed to or collected from gets `hosts/<host>/COLLECTION_FAILED.txt` and an entry in `failed_hosts` / `failed_reasons` in `cluster_summary.json`. The run exits non-zero (1) when no host could be collected; a partial run still exits 0, so check the summary. A host that does not answer any more during its run is given up after about 2 minutes. An archive that arrives cut off or damaged also counts as a failed host: what can be read of it is merged, `COLLECTION_FAILED.txt` names the file in which it ends, and the run keeps the archive and exits 1.

> **Hosts that are DOWN:** a host without a container that is UP is not contacted. It is named in a warning, at the end of the run and in `skipped_down_hosts` in `cluster_summary.json`. To collect one anyway, use `--host <ip>`.

> **Stopping a run:** Ctrl+C, SIGTERM, a closed terminal or lost SSH session (unless started with `nohup`), and an output that nobody reads any more (for example after `2>&1 | head`) stop the run. It stops its commands, stops the collector on every host it was copied to, and removes the copied binaries, all temporary files and the unfinished bundle. Then it exits 1. This can take up to a minute; a second Ctrl+C does not cut it short. Hosts that could not be cleaned up are named. Without `--upload`, a node also stops by itself when the connection to the collecting host is gone, for example because that process was killed. With `--output - --compression xz` a run whose bundle nobody reads goes on and says `Bundle INCOMPLETE` at its end. `kill -9` of the collecting process leaves no time to clean up: `/opt/weka/weka-log-collector/*-<pid>` and `/tmp/wlc-deploy-<pid>-*` can stay on the hosts, and `/tmp/wlc-host-*` on the collecting host.

### Large clusters (50+ nodes)

The default settings are tuned for small-to-medium clusters. For large clusters:

- **Always use `--start-time`** — without a time window, log collection per node can be very large. A 2–4 hour window is recommended for incident collection.
- **Set `--output` to a filesystem with enough space** — the default `/opt/weka/weka-log-collector/bundles/` may be limited. A 180-node cluster with a 2-hour window typically produces 5–15 GB.
- **Increase `--cmd-timeout`** — on busy large clusters, commands like `weka events` can take longer than the default 120s. It applies on every host too, and the time limit for the whole run of a host grows with it.

```bash
# Recommended for large clusters (100+ nodes)
weka-log-collector \
  --start-time -2h \
  --output /opt/weka/weka-logs.tar.gz \
  --cmd-timeout 180s
```

---

## Trace collection

`--collect-traces` bundles Weka traces alongside the standard log collection. The tool uses the `trace_extractor` binary, which is **shipped in this repo** — a `git pull` on any Weka node picks it up automatically alongside `weka-log-collector`.

| Binary | Architecture |
|---|---|
| `trace_extractor-amd64` | Linux amd64 (x86_64) |
| `trace_extractor-arm64` | Linux arm64 (aarch64) |
| `trace_extractor` | older amd64 build, kept unchanged only as a fallback (see below) |

Both current binaries are built from the WEKA source tree (`scripts/tracing/trace_extractor`); the exact source commit and SHA-256 of each are recorded in `TRACE_EXTRACTOR_SOURCE`. Rebuild them when the upstream tool changes. The older `trace_extractor` skips shard files with 5-digit serials; it is not used when the arch-specific binaries are present. It stays untouched because older wlc versions ran `chmod +x` on it inside the checkout, and changing a file that is modified locally would make `git pull` refuse on those nodes. wlc no longer modifies files in the checkout; if the extractor is not executable it runs a temporary copy.

### Requirements

- `--start-time` is **required** — traces have no safe default window.
- Time window (`--end-time` minus `--start-time`) must be **≤ 1 hour** (one minute of slack, so `--start-time -1h` works). If the window is larger, or if `--start-time` is omitted, trace collection is skipped with a `[WARN]`, recorded as `"status": "skipped"` in the manifest and summary; the rest of log collection continues normally.

- The trace status is `ok`, `no_shards`, `failed`, `timeout`, `skipped` or `partial`. `partial` means that traces were collected, but that there is no trace data for the window, or none from before its start, so its beginning may be missing. The reason is printed and in the manifest. `ok` does not prove that the whole window is covered: gaps in the middle, at the end or of a single process are not detected.

### Filter expressions

Without `--trace-filter`, all traces are collected (`--all`). Pass one or more `--trace-filter` flags to scope collection:

```
--trace-filter "container=drives0"                    # all traces from drives0
--trace-filter "container=drives0 and slot=1"         # slot 1 of drives0 only
--trace-filter "container=compute0 and slot=0"
--trace-filter "container=frontend0"
```

Multiple `--trace-filter` flags are **OR'd together** — each is passed as a separate `--filter` argument to `trace_extractor`.

```bash
# Collect traces from drives0 OR compute0
weka-log-collector --collect-traces --start-time -30m \
  --trace-filter "container=drives0" \
  --trace-filter "container=compute0"
```

### Combinations

**Local node, last 30 minutes, all traces**
```bash
weka-log-collector --collect-traces --start-time -30m --local
```
Collects logs and traces from the current node only. No SSH. Fastest option when you're already on the node of interest.

**Local node, filtered traces**
```bash
weka-log-collector --collect-traces --start-time -30m --local \
  --trace-filter "container=drives0 and slot=1"
```
Same as above but scopes traces to a specific container/slot. Produces a much smaller trace archive.

**Cluster-wide, all traces**
```bash
weka-log-collector --collect-traces --start-time 2026-08-01T14:00 --end-time 2026-08-01T14:30
```
Deploys `trace_extractor` to every backend node alongside `weka-log-collector`. Each node runs trace collection locally and the per-node trace archives are merged into the bundle under `hosts/<hostname>/traces/`.

**Cluster-wide, filtered traces, explicit window**
```bash
weka-log-collector --collect-traces \
  --start-time 2026-08-01T14:00 --end-time 2026-08-01T14:30 \
  --trace-filter "container=drives0 and slot=1"
```
Collects the standard log bundle from all nodes plus filtered traces from each. The same filter is applied on every node — useful when the same container/slot is present across all backends.

**Single node via `--container-id`**
```bash
weka-log-collector --collect-traces --start-time -30m \
  --container-id 0 \
  --trace-filter "container=drives0 and slot=1"
```
`--container-id 0` resolves to its host (e.g. `csta01.lab`) and scopes both log collection and trace collection to that one node. Useful when you know which node saw the issue. Combine with `--trace-filter` to keep the trace archive small.

**Multiple nodes via repeated `--container-id`**
```bash
weka-log-collector --collect-traces --start-time -30m \
  --container-id 0 --container-id 6 \
  --trace-filter "container=drives0"
```
Collects from the two hosts that own container IDs 0 and 6. If both resolve to the same host, only one SSH session is opened.

### Bundle layout

Traces land under `hosts/<hostname>/traces/` in the merged archive alongside the standard per-node collection:

```
<cluster>-weka-logs-<timestamp>/
  hosts/
    csta01.lab/
      traces/
        csta01-lab-traces-<timestamp>.tar.gz
      system/
        ...
      weka/
        ...
    csta02.lab/
      traces/
        csta02-lab-traces-<timestamp>.tar.gz
      ...
  cluster/
    ...
```

---

## Kubernetes (Weka-on-K8s)

The `k8s` subcommand collects diagnostics from a Weka-on-Kubernetes deployment. It requires `kubectl` and a valid kubeconfig — either on the local machine or on an SSH jump host.

```
Usage: weka-log-collector k8s [flags]

Flags:
  --k8s-host HOST      SSH jump host with kubectl + kubeconfig (e.g. jump.server.internal)
                       Omit to run kubectl locally (kubeconfig must be configured on PATH)
  --kubeconfig PATH    Path to kubeconfig file (on the jump host when --k8s-host is set)
  --operator-ns NS     Override auto-detected Weka Operator namespace
                       (default: auto-detect, fall back to weka-operator-system)
  --cluster-ns NS      Override auto-detected WekaCluster pod namespace
                       (default: auto-detect via WekaCluster CRD)
  --cluster-name NAME  Target a specific WekaCluster CRD by name
                       (required when multiple WekaCluster CRDs exist in the same namespace)
  --csi-ns NS          Override auto-detected CSI plugin namespace
                       (default: auto-detect, fall back to weka-csi-plugin)
  --output PATH        Output .tar.gz path (default: /opt/weka/weka-log-collector/bundles/<cluster>-weka-logs-<ts>.tar.gz
                       when /opt/weka exists on the local host, otherwise ./weka-log-collector/bundles/)
  --compression        Compression format: gzip|xz  (default: gzip; xz requires system xz binary, falls back to gzip if not found)
  --anonymize          Replace identifying values (hostnames, IPs, MACs, cluster name) with placeholders.
                       Mapping written next to the bundle as <bundle>.anonymization-key.json.
  --anonymize-key      Override path for the anonymization mapping JSON (default: alongside the bundle)
  --upload             Upload bundle to Weka Home after collection (requires 'weka cloud enable' inside a compute pod)
  --cmd-timeout        Timeout per kubectl command (default: 60s)
  --verbose            Print detailed progress
```

### Examples

```bash
# Collect via SSH jump server (most common for Weka-on-K8s)
weka-log-collector k8s --k8s-host jump.internal

# Run locally when kubectl is already configured
weka-log-collector k8s

# Override namespaces when auto-detection fails
weka-log-collector k8s --k8s-host jump.internal --cluster-ns my-weka --csi-ns my-csi

# Target a specific WekaCluster when multiple exist
weka-log-collector k8s --k8s-host jump.internal --cluster-name production-cluster

# Save bundle to specific path
weka-log-collector k8s --k8s-host jump.internal --output /tmp/k8s-bundle.tar.gz

# Anonymize identifying values before sharing
weka-log-collector k8s --k8s-host jump.internal --anonymize
```

### Namespace auto-detection

The tool automatically discovers Weka namespaces by querying the `wekacluster` CRD. Typical Weka-on-K8s deployments have the operator and WekaCluster pods in the same namespace (`weka-operator-system`); the tool handles this correctly and avoids duplicate collection. CSI is detected separately (typically `weka-csi-plugin`) and skipped gracefully if not installed.

### What the k8s subcommand collects

**Cluster level**
- `kubectl describe nodes` (all nodes — kubelet args, allocatable resources, conditions, events)
- Events across all namespaces
- Namespaces, StorageClasses, PersistentVolumes, PersistentVolumeClaims
- CSIDrivers, CSINodes, CSIStorageCapacities
- WekaCluster CRD (spec + status) and all optional Weka CRDs: WekaFilesystem, WekaSnapshot, WekaFilesystemGroup, WekaClientSet, WekaLocalVolume, WekaBackup, WekaQuota, WekaObjectStore

**Weka Operator**
- Controller-manager pod logs (current + previous)
- Node-agent daemonset pod logs (current + previous, one per K8s node)
- `weka-drivers-dist` pod logs
- Pod describe + events for all operator pods
- WekaCluster CRD instance describe

**WekaCluster pods** (compute, drive, frontend)
- Pod logs for all containers (current + previous)
- Pod describe + events per pod
- **Cluster-wide weka commands** (run once from first responsive compute pod, stored under `weka-commands/`):
  identity & status (`weka status`, `weka status rebuild`, `weka alerts`, `weka version`, `weka version current`, `weka user`),
  cluster topology (`weka cluster servers list`, `weka cluster container -v`, `weka cluster container net`, `weka cluster process -v`, `weka cluster drive -v`, `weka cluster bucket -v`, `weka cluster failure-domain`, `weka cluster task`),
  filesystems (`weka fs -v`, `weka fs group`, `weka fs snapshot -v`, `weka fs tier s3 -v`),
  events (`weka events --severity major|warning --start-time -8h --num-results 100000`, with at least a 5 minute timeout),
  security (`weka security kms`),
  debug (`weka debug traces status`, `weka debug override list`, `weka debug net links`, `weka debug blacklist list`, `weka debug buckets dist`)
- **Per-pod weka local commands** (stored under each pod's `weka-local-commands/`):
  `weka local ps -v`, `weka local status -v`, `weka local resources --json`
- **Per-pod OS diagnostics** (stored under each pod's `os/`):
  `uname -a`, `/etc/os-release`, `df -h`, `/proc/meminfo`, CPU count, `ip addr`, `ip route`, `ps aux`, `dmesg -T`
- Full `/opt/weka/logs/` tree via `kubectl exec` — syslog, output, supervisord, shelld, nginx, events, api logs, wtracer logs (PVC-backed, survives pod restarts)

**CSI plugin** (if installed)
- Controller pod logs (current + previous)
- Node daemonset pod logs (current + previous, one per K8s node)
- Pod describe + events
- Namespace events

A `collection_manifest.json` at the bundle root records the total commands run, failed commands, and timestamps.

With `--upload`, the bundle is copied into a pod and uploaded from there. The run waits until the pod says that the upload is done; a kubectl call that fails in between is tried again. The copy is removed from the pod at the end, also after Ctrl+C or an error. If that fails, the run prints the path in the pod.

### Bundle output

The k8s bundle is structured as:

```
<cluster>-weka-logs-<timestamp>/
  collection_manifest.json
  cluster/
    nodes_describe.txt
    events.txt
    storageclasses.txt
    persistentvolumes.txt
    persistentvolumeclaims.txt
    csidrivers.txt
    csinodes.txt
    wekacluster.yaml
    wekafilesystem.yaml
    ...
  operator/
    pods_wide.txt
    events.txt
    weka-operator-controller-manager-xxx/
      logs/current.log
      logs/previous.log
      describe.txt
    weka-operator-node-agent-xxx/  (one per node)
      ...
  wekacluster/
    pods_wide.txt
    events.txt
    weka-commands/
      weka_status.txt
      weka_alerts.txt
      weka_version.txt
      weka_fs.txt
      weka_cluster_container.txt
      ... (24 cluster-wide weka commands)
    <cluster>-compute-xxx/
      logs/current.log
      logs/previous.log
      describe.txt
      weka-local-commands/
        weka_local_ps.txt
        weka_local_status.txt
        weka_local_resources.json
      os/
        uname.txt
        df.txt
        ip_addr.txt
        ... (OS diagnostics)
      opt-weka-logs/
        syslog
        output
        supervisord.log
        ...
    <cluster>-drive-xxx/
      ...
  csi/
    pods_wide.txt
    events.txt
    csi-wekafsplugin-controller-xxx/
      ...
    csi-wekafsplugin-node-xxx/  (one per node)
      ...
```

---

## Uploading to Weka Home

Add `--upload` to any collection command to send the archive directly to Weka Home:

```bash
weka-log-collector --start-time -2h --upload
weka-log-collector --local --upload
```

A failed upload exits non-zero (1) for `--local --upload` and `k8s --upload`, and for cluster `--upload` when no node uploaded; the local bundle is kept. If a cluster run with `--upload` is stopped, or a node reaches its time limit, the node removes its own bundle. With `--collect-traces`, each node gets extra time (`--trace-timeout` plus 75 minutes) for the trace step and for uploading the larger archive (about 1 GB at the uploader's own pace), and its trace outcome is printed as it finishes.

You can also upload a previously collected file:

```bash
weka-log-collector --upload-file /opt/weka/weka-log-collector/bundles/mycluster-weka-logs-2026-04-20.tar.gz
```

**Requirements:** `weka cloud enable` must be configured on the node. The tool uses the node's built-in uploader daemon (inotify-based) — no extra credentials needed.

**How it works:**
1. Archive is staged into an active Weka container directory (`/opt/weka/<container>/`)
2. A symlink named `wlc:<timestamp>:<hostname>:<filename>` is created in the support upload dir
3. The uploader daemon detects the symlink via inotify and uploads to `api.home.weka.io`
4. Symlink is cleaned up on success

> The `Target:` line shows where the archive goes. If the cluster uses **Local Weka Home (LWH)**, it is uploaded there; the tool does not check whether that LWH forwards to Cloud Weka Home.

### Distributed upload (`--upload` in cluster mode)

When `--upload` is used in cluster mode (without `--local`), collection and upload happen in a distributed fashion: each node independently collects its own archive and uploads it directly to Weka Home in parallel. No single-node bottleneck. The orchestrator handles cluster-wide commands and uploads its own archive; remote nodes each handle their own node-local data.

---

## Bundle management

Bundles are stored in `/opt/weka/weka-log-collector/bundles/` by default.

`--list-bundles` and `--clean-bundles` operate cluster-wide by default (SSH to all nodes), or locally with `--local`.

```bash
# List all bundles across the cluster
weka-log-collector --list-bundles

# List bundles on local node only
weka-log-collector --list-bundles --local

# Remove a specific bundle
weka-log-collector --rm-bundle mycluster-weka-logs-2026-04-20T10-00-00.tar.gz

# Remove all bundles on all cluster nodes
weka-log-collector --clean-bundles

# Remove all bundles on local node only
weka-log-collector --clean-bundles --local
```

---

## Tab completion

```bash
source <(./weka-log-collector --completion)
```

This also installs the completion script to `/etc/bash_completion.d/weka-log-collector` so future shell sessions load it automatically. Add the line to your `.bashrc` for this session. Completes all flags, profile names, and common time values. The `k8s` subcommand has its own completion branch with k8s-specific flags.

---

## Extra commands

Place custom shell commands in `/opt/weka/weka-log-collector/extra-commands` (one per line, `#` for comments) and pass `--extra-commands` to include their output in the archive. Commands already collected by the default profile are skipped automatically.

---

## Exit codes and gaps in a bundle

| Code | When | Bundle |
|---|---|---|
| 0 | The bundle is complete, and uploaded if that was asked for | Kept. Removed after an upload, except by `k8s` |
| 0 | Some hosts failed or are DOWN, some commands or traces failed, or there is no WEKA login | Kept. Read the end of the output or the fields below |
| 1 | Bad arguments, another run is active, or the bundle cannot be created | None |
| 1 | The run was stopped (Ctrl+C, SIGTERM, lost terminal) | Removed if it was unfinished |
| 1 | A write failed: `Bundle INCOMPLETE` | Kept, but ends early, and not uploaded |
| 1 | Host archives could not be merged completely | Kept, and so are these archives. Their paths are printed |
| 1 | The file with the `--anonymize` mapping could not be written | Kept, but its placeholders cannot be decoded |
| 1 | No host could be collected | Kept, with the cluster-wide output and the reasons |
| 1 | The hosts of the cluster could not be listed, so only this host was collected | Kept |
| 1 | The upload failed (in a cluster run: on every host) | Kept |
| 2 | Unknown flag or a flag value that cannot be read | None |

Fields that say what is missing. A field that does not apply is left out.

| Field in `collection_manifest.json` | Meaning |
|---|---|
| `weka_down`, `weka_no_auth` | `weka status` failed, or needs a login |
| `not_root` | The run was not started as root, so some files may be missing without an error |
| `skipped_commands` | Number of WEKA commands of this host that were not run because of that |
| `cluster_commands` | `--local`: `total`, `failed` and `skipped` cluster-wide commands, and the `skip_reason` |
| `cluster_fallback_reason` | Why a cluster run has only this host |
| `journal_oldest` | Time of the oldest entry of the system journal |
| `traces.status`, `traces.reason` | See [Trace collection](#trace-collection) |
| `traces.shards_in_window` | Trace files that were started in the window. The newest ones from before it are collected too |

| Field in `cluster_summary.json` | Meaning |
|---|---|
| `failed_hosts`, `failed_reasons` | Hosts that could not be collected |
| `skipped_down_hosts` | Hosts that were not contacted, because none of their containers is UP |
| `host_status` | Per host: `weka_down`, `weka_no_auth`, `not_root`, `failed_commands`, `skipped_commands`, `failed_files` |
| `cluster_commands` | As above |

---

## Troubleshooting

Every run writes a debug log to `/opt/weka/weka-log-collector/logs/weka-log-collector-<timestamp>.log`. The path is printed at startup:

```
Debug log: /opt/weka/weka-log-collector/logs/weka-log-collector-2026-04-20T11-05-00.log
```

The log always includes verbose output (commands run, files collected/skipped, warnings, errors) regardless of the `--verbose` flag — useful for diagnosing issues after the fact without re-running. Messages are redacted like the bundle.

---

## Space safety

Before writing, the tool checks:
- At least 200 MB free on the output filesystem (local and each remote node)
- At least 200 MB free in `TMPDIR` (default `/tmp`) on the node that runs a cluster collection, because the archives of all hosts pass through it, and on every node that collects traces. Without it a node leaves the traces out and collects the rest
- Nodes with low disk space are warned but collection continues where possible

Use `--output` to write to a different filesystem if space is tight.

If a write to the bundle fails during the run, for example because the disk is full, the run says `Bundle INCOMPLETE` with the reason, does not upload the bundle and exits 1. The bundle ends early but stays on disk, because what it holds can still be unpacked. Only a node of a cluster run with `--upload` removes its own.

In a cluster run the archive of each host waits in `TMPDIR` until it is merged, and is deleted only when all of it is in the bundle. If there is no room for one, or a write fails, the archives that are left stay there, the run prints their paths and exits 1. Each of them is a bundle of one host that can be used on its own; with `--anonymize` they are not anonymized yet. With `--compression xz` they can only be deleted at the end, so there must be room for all of them and the bundle at once; if there is not, the run says so and uses gzip.

If the disk that holds `/opt/weka` is at the free-space limit of WEKA's trace retention, WEKA deletes its oldest traces to make room for what this tool writes there; point both `--output` and `TMPDIR` (temporary files, `/tmp` by default) to another disk to avoid that.

---

## Privacy & security

This tool is designed to collect diagnostic data only. Credentials are not collected on purpose, and those that appear in command output or logs are replaced by the rules below. The rules work on names and patterns, so they cannot guarantee that no secret is left.

**What is deliberately excluded:**
- Kubernetes Secret values — only names and types are collected (`NAME` + `TYPE` columns, no `.data`)
- kubeconfig files

**What is read outside `/opt/weka`:** system logs in `/var/log`, configuration files in `/etc` (e.g. `fstab`, `resolv.conf`, `sysctl.d`, with the `smbw` profile also `sssd.conf`), `/proc` including the command line of every process, and the last 1000 lines of root's shell history (`--no-shell-history` skips the history). In Kubernetes mode, pod descriptions and resource YAML include the environment variables of the pods.

**Never redacted:** trace archives (`--collect-traces`) and other binary files such as `atop.stats`. They are stored as they are; an atop file holds process command lines.

**Credential redaction (applied to command output, logs and the tool's own messages):**
Any value whose key name contains a credential-like substring is automatically replaced with `[REDACTED]` before being written to the archive. This covers all weka CLI outputs (e.g. fields like `pcsPass`, `dbPass`, `join_secret`), system command outputs, k8s ConfigMaps, and extra-command outputs. Patterns matched: `password`, `passwd`, `pwd`, `pass` (catches camelCase like `pcsPass`, `dbPass`), `token`, `secret`, `api-key` / `api_key`, `auth`, `credential`, `private-key`, `access-key`, `signing-key`, and names ending in `master…key`, `wrapped…key` or `role-id`. Also replaced whatever their key name: private key blocks (`BEGIN … PRIVATE KEY`), logins in URLs (`http://user:password@host`), `Authorization` headers, credential command-line options, passwords given to the weka CLI as an argument, and password options of common tools (`sshpass -p`, `curl -u`, `ldapsearch -w`, `ipmitool -P`, `mysql -p`, …). Linux audit records (`EXECVE`, `PROCTITLE`, `USER_CMD`) are decoded, and their arguments replaced if the command line holds a credential. In JSON an array is replaced as a whole, and for passwords and keys a nested object too. In Kubernetes output the `value` that follows a credential-named `name` (a pod's environment variable) is replaced as well. JSON and YAML formatting is preserved exactly (only the value is replaced).

**What IS in the bundle that you should be aware of:**
- Pod logs and container logs — may contain hostnames, IP addresses, filesystem paths, and internal service URLs
- Weka cluster status — cluster name, node IPs, filesystem names, capacity figures
- ConfigMap content (credential keys redacted as above)
- Kubernetes node names, namespace names, and pod names

**Recommendation:** Review the bundle before sharing externally, especially if the cluster handles regulated data. The bundle can be inspected with `tar -tzf <bundle>.tar.gz` and individual files extracted for review.

### File permissions

Bundles, debug logs, anonymization keys and the temporary copy for an upload are created with mode `0600`. An output file that already exists is replaced.

- With `sudo`, the files belong to the user who ran it, so you can copy the bundle as yourself. In a root shell (`sudo su -`, root login) they belong to root; the tool then prints the `chown` command for the bundle.
- A run as root also sets bundles and debug logs of earlier runs in `/opt/weka/weka-log-collector/bundles/` and `logs/` to `0600`, without changing their owner.
- With `--output - > file` the shell creates the file, so its mode follows your `umask`: run `umask 077` first. An `--output` that is a device or a pipe is not changed, and the target of a symlink keeps its owner.

### Anonymization (`--anonymize`)

For environments where bundles cannot leave the customer site without identifying information removed (Federal, regulated industries, dark sites), pass `--anonymize`. Supported by both the standard collection mode and the `k8s` subcommand. The tool replaces customer-identifying values with placeholders that preserve enough structure for support engineers to follow a single host across files:

| Type | Original | Replacement |
|---|---|---|
| Hostname | `cst1` | `host-1` (trailing digits preserved) |
| Hostname (no digits) | `mainnode` | `host-a` (a-z fallback) |
| Hostname (collision) | `web-1`, `db-1` | `host-1`, `host-1b` |
| IPv4 | `10.0.94.110` | `x.x.x.110` (last octet preserved) |
| MAC | `1c:34:da:41:05:22` | `xx:xx:xx:41:05:22` (last 3 bytes preserved) |
| Cluster name | `weka-cst` | `weka-cluster` |
| Cluster GUID | `5ebea9ae-d1ed-...` | `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` |
| FQDN | `cst1.wekaad.net` | `host-1.example.invalid` |
| AD domain | `cst.wekaad.net` | `example.invalid` |
| Kerberos realm | `CST.WEKAAD.NET` | `EXAMPLE.INVALID` |
| NetBIOS | `weka-smb` | `cluster-smb` |

Container names (`drives0`, `compute0`, ...), PIDs, drive/node UIDs, and role/status strings are **not** changed — they don't identify the customer and are useful for debugging.

The bundle filename gets an `-anon` suffix (`<cluster>-weka-logs-<ts>-anon.tar.gz`) and the in-archive top-level directory uses `weka-cluster` instead of the real cluster name. The cluster name does not appear anywhere in the archive.

A mapping file is written **next to** the bundle (not inside it) as `<bundle-name>.anonymization-key.json`. The customer keeps this file at their site — it lists every original→placeholder transformation so they can decode references later when troubleshooting with support. Override the mapping path with `--anonymize-key`.

```bash
# Default — mapping next to bundle
weka-log-collector --anonymize

# Custom mapping path
weka-log-collector --anonymize --anonymize-key /secure/cst-key.json
```

---

## Developer guide

### Prerequisites

```bash
# Go 1.21+
go install github.com/go-task/task/v3/cmd/task@latest
go install honnef.co/go/tools/cmd/staticcheck@latest
```

### Commands

| Command | What it does |
|---------|-------------|
| `task fmt` | Format code |
| `task vet` | Static analysis |
| `task lint` | Linter (staticcheck) |
| `task test` | Unit tests |
| `task build` | Build binary for current platform |
| `task build-linux` | Cross-compile static Linux binary (amd64) |
| `task build-linux-arm64` | Cross-compile static Linux binary (arm64) |
| `task build-darwin` | Cross-compile macOS binary (Intel) |
| `task build-darwin-arm64` | Cross-compile macOS binary (Apple Silicon) |
| `task check` | All of the above in order |

Run `task check` before every commit. All fmt, vet, lint, and test failures must be resolved. Stage and commit all four platform binaries alongside code changes (`weka-log-collector`, `weka-log-collector-arm64`, `weka-log-collector-darwin`, `weka-log-collector-darwin-arm64`).

### Constraints

- No external dependencies — stdlib only
- No CGo — static binaries for all platforms
- Single file — all implementation in `main.go`

---

## License

GPL v3.0 — see [LICENSE](LICENSE).
