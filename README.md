<p align="center">
  <a href="https://github.com/jpvelasco/nyx/actions/workflows/ci.yml"><img src="https://github.com/jpvelasco/nyx/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/jpvelasco/nyx/releases/latest"><img src="https://img.shields.io/github/v/release/jpvelasco/nyx" alt="Release"></a>
  <a href="https://github.com/jpvelasco/nyx/blob/main/LICENSE"><img src="https://img.shields.io/github/license/jpvelasco/nyx" alt="License"></a>
  <a href="https://github.com/jpvelasco/nyx/blob/main/go.mod"><img src="https://img.shields.io/github/go-mod/go-version/jpvelasco/nyx" alt="Go"></a>
  <a href="https://www.npmjs.com/package/nyx-audit-cli"><img src="https://img.shields.io/npm/v/nyx-audit-cli" alt="npm"></a>
</p>

# nyx

Your homelab should be doing what you think it's doing. **nyx** proves it.

Validate your network behavior against a declared YAML intent model — VLAN isolation, VPN routing, host counts, route correctness — all verified with live network checks. When something drifts, nyx tells you exactly what changed and how to fix it.

Every command produces structured JSON for automation and AI agent consumption.

**Install from npm:** [`nyx-audit-cli`](https://www.npmjs.com/package/nyx-audit-cli) — `npm install -g nyx-audit-cli`

## Quick Start

```bash
# Install prebuilt binary (recommended)
npm install -g nyx-audit-cli

# The binary ships as a per-platform optional dependency (nyx-audit-cli-<os>-<arch>);
# no install script runs, so npm's allow-scripts policy cannot block it.

# Or build from source (requires the Go version in go.mod, currently 1.26.8)
git clone https://github.com/jpvelasco/nyx.git && cd nyx && make build

# Discover hosts on a subnet (sudo recommended for complete nmap ping sweeps)
sudo nyx discover --subnet 10.0.10.0/24

# Run a full audit from a spec file (sudo recommended when the spec includes subnet_discovery)
sudo nyx audit --spec examples/homelab.yaml

# Check environment health — never needs elevation
nyx doctor
```

Elevation is recommended for nmap subnet scans, not required to run nyx. See [Privileges](#privileges).

### Longer-Term Confidence

Once you've verified your network is behaving correctly, lock in that baseline. Future drift checks will show you exactly what changed — new failures, degradations, or fixes — so you can sleep at night knowing your segmentation and policies are still holding.

```bash
# After a clean audit, lock in the latest saved snapshot as the baseline
sudo nyx audit --spec examples/homelab.yaml
nyx snapshot baseline          # uses the latest saved snapshot from that audit
# optional: nyx snapshot list

# Days or weeks later, re-audit and check drift
sudo nyx audit --spec examples/homelab.yaml && nyx drift status
```

`nyx snapshot baseline` with no path is enough after a fresh audit — including in a new process. Pass an explicit snapshot file only to restore a specific older snapshot. See [Snapshot & Drift Detection](#snapshot--drift-detection).

For the full story of what this feels like on a real multi-VLAN homelab (including when things go wrong and drift catches it), see [docs/walkthrough.md](docs/walkthrough.md).

## Prerequisites

- **Go 1.26.8** — to build from source (`go.mod` is authoritative if this drifts)
- **nmap** — required for `discover` and `subnet_discovery` assertions

  nyx does not bundle nmap. Install it for your platform:

  | Platform | Command |
  |----------|---------|
  | Ubuntu/Debian | `sudo apt install nmap` |
  | Fedora/RHEL | `sudo dnf install nmap` |
  | Arch Linux | `sudo pacman -S nmap` |
  | macOS | `brew install nmap` |
  | Windows | `winget install nmap` |

  If nmap is missing, `nyx doctor` will show the exact install command for your system.

- **Privileges** — nyx itself does not need root. Elevation is recommended only for complete nmap subnet scans on some platforms. See the [privilege matrix](#privileges).

## Privileges

`nyx doctor` does not need root or admin. Its nmap check says "no root/admin needed to run nyx" — that means the binary and most commands run as a normal user. A few scan types produce more complete results with elevation.

| Command | Elevation |
|---------|-----------|
| `discover` | **Recommended** on Linux/macOS for complete `nmap -sn` ping sweeps. Unprivileged nmap often cannot send raw ICMP/SYN and may miss hosts. On Windows, nmap typically needs Npcap; some scan types may need admin. |
| `init` | **Recommended** for complete host counts — `init` requires nmap on PATH and runs polite `nmap -sn` sweeps. Elevation is not required to generate a spec. |
| `audit` | **Depends on the spec.** Recommended when the spec includes `subnet_discovery`. Other assertion types usually run unprivileged. |
| `verify-isolation`, MCP `ping_target` | **Sometimes.** These use ICMP ping. Many modern systems allow unprivileged ICMP sockets; older Linux setups may need `CAP_NET_RAW` or root. Ping does not always need root. |
| `doctor` | **Never.** |
| `check-routes`, `check-vpn` | **Never.** |
| `omada`, `opnsense`, `provider` | **Never.** |
| `credentials`, `snapshot`, `drift`, `mcp`, `logs`, `interfaces` | **Never.** |

| Assertion type | Elevation |
|----------------|-----------|
| `subnet_discovery` | **Recommended** — same `nmap -sn` ping sweep as `nyx discover`. |
| `isolation`, `network_health` | **Sometimes** — ICMP ping, same caveats as above. |
| `port_check` | **Usually never.** Local scans use nmap `-sT` (TCP connect), which typically works unprivileged. SYN scans (`-sS`) need root; nyx does not use them. |
| `dns_check`, `route_check`, `vpn_route`, `acl_check` | **Never.** |

Probe-backed assertions (`runner: <probe>`) execute remotely over SSH (`ping`, `nc -z`, or `nslookup` on the probe). The local nyx process needs no elevation.

## Commands

| Command | Description | Backends Used |
|---------|-------------|---------------|
| `discover` | Discover hosts in a subnet via nmap ping sweep | nmap |
| `check-routes` | Validate route and gateway to a target IP | system (ip route) |
| `check-vpn` | Verify traffic routes through a VPN tunnel | system (ip route) |
| `verify-isolation` | Check that a target is unreachable (isolation) | system (ping) |
| `audit` | Run all assertions from a YAML spec file | nmap + system |
| `doctor` | Check environment health and optional spec validation | all |
| `provider` | Provider management (`list` subcommand) | all |
| `omada` | Omada SDN vendor commands (`info`, `import`, `check`) | omada backend |
| `opnsense` | OPNsense vendor commands (`info`, `import`, `check`) | opnsense backend |
| `snapshot` | Manage audit history (`baseline`, `list`, `delete`, `clear-baseline`) | — |
| `drift` | Detect drift in audit results (`status`, `compare`) | — |
| `logs export` | Export the log rotation set as a PII-scrubbed artifact for bug reports (`--no-scrub` for raw) | — |
| `mcp serve` | Start MCP server for AI agent integration | all |
| `version` | Print version | — |

### Global Flags

```
--json            Output as JSON (available on all commands)
--output <path>   Write output to file instead of stdout
--spec <file>     Path to YAML spec file (used by audit)
--verbose         Verbose output with additional evidence
--timeout <dur>   Timeout for operations (default 120s)
```

## YAML Spec Format

nyx validates your network against a declared intent model:

```yaml
version: 1
site: home-lab

networks:
  - name: trusted
    cidr: 10.0.10.0/24
    gateway: 10.0.10.1
    zone: trusted
    vlan: 10
  - name: iot
    cidr: 10.0.60.0/24
    gateway: 10.0.60.1
    zone: iot
    vlan: 60
  # ... more VLANs

vpn:
  - name: home-wg
    type: wireguard
    interface: wg0
    expected_routes:
      - 10.0.0.0/8
    mode: split-tunnel

policies:
  - name: iot-to-trusted-deny
    from: iot
    to: trusted
    action: deny

assertions:
  - type: subnet_discovery
    network: trusted
    expect_hosts_min: 10
    expect_hosts_max: 30
  - type: isolation
    from: iot
    to: trusted
    expect: deny
  - type: vpn_route
    vpn: home-wg
    target: 10.0.20.50
    expect_tunnel: true
  - type: route_check
    target: 10.0.10.1
```

See `examples/homelab.yaml` for the complete realistic 7-VLAN example used throughout this document.  
See the [full structured spec reference](docs/spec.html) (modern HTML).  
See `docs/walkthrough.md` for the full narrative — what it actually feels like to land on a complex network, hit real problems, get useful recommendations, and use drift to sleep better at night.

### Assertion Types

| Type | Description | Key Fields |
|------|-------------|------------|
| `subnet_discovery` | Count hosts in a network | `network`, `expect_hosts_min`, `expect_hosts_max` |
| `isolation` | Verify zone-to-zone unreachability | `from`, `to`, `expect: deny` |
| `vpn_route` | Check traffic routes through VPN | `vpn`, `target`, `expect_tunnel` |
| `route_check` | Verify route exists to target | `target` |
| `port_check` | Verify TCP ports are open | `target`, `ports`, `expect: open` |
| `dns_check` | Verify DNS resolution | `query`, `expect_ip`, `server` |
| `network_health` | Verify latency and packet loss | `target`, `expect_latency_ms`, `expect_loss_pct` |
| `acl_check` | Verify controller policy enforcement | `provider`, `policy`, `expect: enforced` |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | All checks passed |
| 1 | One or more assertions failed |
| 2 | Execution error or invalid configuration |
| 3 | One or more warnings |

## Snapshot & Drift Detection

After a clean audit, save the result as a baseline. With no path, `nyx snapshot baseline` uses this process's audit if one just ran; otherwise it loads the most recent snapshot from `~/.nyx/snapshots/` (same fallback as `nyx drift status`). After a fresh audit in a new process you do not need to copy a timestamped path:

```bash
nyx snapshot baseline
```

Later, after re-running an audit, check what changed:

```bash
nyx drift status
```

The drift report shows new failures, degradations, fixes, and improvements with a clear net change summary. Pass an explicit file only to restore a specific older snapshot:

```bash
nyx snapshot baseline ~/.nyx/snapshots/snapshot-20250601-140000.json
```

### Snapshot Commands

| Command | Description |
|---------|-------------|
| `nyx snapshot baseline` | Set baseline from this process's audit, or the latest saved snapshot |
| `nyx snapshot baseline <file>` | Restore baseline from a specific saved snapshot |
| `nyx snapshot list` | List all saved snapshots |
| `nyx snapshot delete [name]` | Delete a snapshot (or all if no name given) |
| `nyx snapshot clear-baseline` | Remove the current baseline |
| `nyx drift status` | Compare latest audit against baseline |
| `nyx drift compare <snap1> <snap2>` | Compare any two snapshots |

Snapshots are stored in `~/.nyx/snapshots/` with automatic rotation at 50 snapshots.

## MCP Server

nyx includes a Model Context Protocol server for AI agent integration:

```bash
nyx mcp serve --transport stdio
```

An HTTP transport is also available for serving multiple local harnesses from
one process — loopback-only with bearer auth:

```bash
NYX_MCP_TOKEN=$(openssl rand -hex 32) nyx mcp serve --transport http --bind 127.0.0.1:9000
```

The listener requires `Authorization: Bearer <NYX_MCP_TOKEN>` on every request
(generated and printed to stderr when the env var is unset), binds to loopback
only, and gives each session its own server state with a 30-minute idle
timeout. The auth, binding, and session design is in
[docs/mcp-http.md](docs/mcp-http.md).

### Harness Config

Generate a ready-to-paste config block for your agent harness:

```bash
nyx mcp config --harness claude            # mcpServers JSON
nyx mcp config --harness codex             # [mcp_servers.nyx] TOML
nyx mcp config --harness claude --write .mcp.json
```

The snippet points at the current nyx executable (override with `--command`) and lists the credential env vars to export. The equivalent `mcpServers` JSON block looks like:

```json
{
  "mcpServers": {
    "nyx": {
      "command": "/path/to/nyx",
      "args": ["mcp", "serve"]
    }
  }
}
```

Credentials stay in environment variables (`OMADA_HOST` / `OMADA_CLIENT_ID` / `OMADA_CLIENT_SECRET` / `OMADA_SITE`, `OPNSENSE_HOST` / `OPNSENSE_API_KEY` / `OPNSENSE_API_SECRET`), the Windows Credential Manager (Omada only; entry `nyx-omada-<host>`, see `nyx omada info` error hints), or the encrypted store (`nyx credentials set`) — never in the config file.

### Available MCP Tools

| Tool | Description |
|------|-------------|
| `discover_subnet` | Discover hosts in a subnet (supports `scan_timing`, `scan_min_rate`) |
| `check_routes` | Check route to a target — returns CheckResult |
| `check_vpn` | Check VPN tunnel routing — returns CheckResult |
| `verify_isolation` | Verify network isolation |
| `run_audit` | Run full audit from spec |
| `load_spec` | Load and validate a spec file |
| `get_interfaces` | List network interfaces |
| `ping_target` | Ping a target |
| `service_triage` | Triage one explicit service IP and port (CLI: `nyx service-triage --target <ip> --port <port>`): one ICMP echo, one TCP connect, and optional HTTP health/readiness GETs, reported separately (ICMP unreachable vs TCP refused vs TCP timeout vs HTTP status) with route device, gateway, source addresses, proxy use and observation times. Never scans, floods, sends inference requests, reconnects, or changes Docker/routes/firewalls. Host and container-network evidence is off by default: `--evidence-source local|<probe>` (MCP `evidence_source` + `spec_file`) runs a fixed read-only command set (`ip` addr/route/neigh, `ss -ltn`, `nft list ruleset`/`iptables -S`, `docker network ls/inspect`; no sudo, no container inspection) on that one source and reports listeners, neighbor state, quoted firewall lines, container network drivers/subnets, and overlap or duplicate-address findings that cite the driver or layer-2 scope; macvlan/ipvlan are reported as facts, not conflicts. Targets must be IP addresses; link-local, multicast, unspecified and metadata addresses and non-plain paths are refused. |
| `run_doctor` | Check environment health + optional spec validation + probe SSH reachability/auth (read-only) |
| `provider_list` | List registered providers |
| `provider_capabilities` | List registered operations and configured connection profiles and sites. `observe: true` verifies controller information access for the selection. The CLI equivalent is `nyx provider capabilities --provider <name> --profile <profile> --observe --json`. |
| `omada_ap_channel_info` / `omada_wlan_optimization` | Read AP channels or WLAN optimization history. Supply `history_id` for a run’s per-AP diagnostics. Select the configured connection with `profile`. For a private CA, pass `ca_cert_path` on the call or set `NYX_OMADA_CA_CERT` on the Nyx process (the call wins; verification stays on unless the call sets `skip_tls_verify`). Pages accept `offset` and `limit`. AP names and MACs require `include_private_details`. |
| `omada_controller_firmware` / `omada_site_config_drift` | Read hardware controller firmware status or compare a site with its saved baseline (`nyx omada site-config snapshot`). Run the same read before and after a change to compare the results. Gateway runtime block-state visibility is tracked in [#308](https://github.com/jpvelasco/nyx/issues/308). |
| `opnsense_query_states` | Inspect a page of states matching `search` or `rule_id` on a configured `profile`. Pass `ca_cert_path` on the call or set `NYX_OPNSENSE_CA_CERT` on the Nyx process for a private firewall CA (the call wins; `skip_tls_verify` is an explicit per-call opt-out). Failures report `tls_verification_failed`, `permission_denied`, `authentication_failed`, `unsupported`, or `transport_error` without exposing hosts or payloads. Counts are returned by default. Set `include_private_details` for the matching state rows and endpoints. |
| `omada_get_info` | Fetch Omada controller metadata (no auth) |
| `omada_list_networks` | List Omada LAN networks/VLANs for a site |
| `omada_list_acls` | List Omada ACL + gateway ACL rules for a site |
| `omada_list_clients` | List Omada connected clients for a site |
| `omada_import` | Import Omada state into an intent spec (networks, policies, assertions) |
| `omada_plan` | Preview ACL rule differences between the controller and a proposed spec (read-only) |
| `omada_apply_acl` | Apply an ACL policy change: create a rule or enable a disabled matching rule. Dry-run is the default; a real apply is followed by a targeted isolation audit |
| `omada_get_uplink_info` | Look up which port/uplink a device is connected to by MAC (port mapping) |
| `omada_list_switch_ports` | List switch ports with connection status, mode, and the VLAN membership of their bound LAN profile |
| `omada_list_lan_profiles` | List a site's LAN profiles — the VLAN membership sets (native + tagged) ports bind to |
| `omada_plan_port` | Preview bringing one switch port to a desired VLAN membership: current vs. desired state and whether an existing profile can be rebound or a new one must be created (read-only) |
| `omada_apply_port_profile` | Bind a switch port to a LAN profile with the desired VLAN membership (find-or-create the matching profile, then bind). Idempotent (`unchanged`/`bound`/`created_and_bound`); dry-run is the default |
| `omada_plan_nat` / `omada_apply_nat` | Compare the requested NAT rule with current site rules. Includes conflict candidates, catalog operation and device verification status. Writes require verified hardware support. |
| `opnsense_plan_nat` / `opnsense_apply_nat` | OPNsense NAT plan/apply: port forwards, one-to-one, and source NAT with double-NAT guard, idempotent creates, and dry-run default |
| `plan_segment` / `apply_segment` | Plan and provision a routed IPv4 VLAN across a selected Omada site and OPNsense firewall, with management isolation and source verification. CLI `nyx segment plan` / `apply`. [Segment provisioning](docs/segment-provisioning.md) |
| `plan_port_forward` / `apply_port_forward` | Composed playbook: plan or apply a port-forward on the backend that owns the egress-path NAT, selected from the live topology report. Routes to OPNsense when it owns NAT, reports the Omada hold when the managed gateway owns it, and refuses on double-NAT or indeterminate topologies. Dry-run default |
| `opnsense_plan_wireguard_peer` | Preview enrollment, allowed-network edits, toggle or removal. Reports overlaps with configured peers, including disabled peers. Supply canonical network prefixes and an exact UUID for existing peers. |
| `opnsense_revoke_wireguard_peer` | Preview or execute a selected peer disable/removal with `dry_run: false`. Reports configuration readback and service status. CLI names are `nyx opnsense plan-wireguard-peer` and `revoke-wireguard-peer`. |
| `opnsense_apply_approved_wireguard_peer` | Reconcile an exact operator-prepared peer record. Preview is the default. The CLI equivalent is `nyx opnsense apply-approved-wireguard-peer`. |
| `opnsense_get_info` | Fetch OPNsense system metadata (version, product, arch) |
| `opnsense_list_interfaces` | List OPNsense interfaces with IP configuration |
| `opnsense_list_firewall_rules` | List OPNsense firewall filter rules |
| `opnsense_list_clients` | List OPNsense DHCP leases (host inventory) |

### Approved WireGuard peer changes

The peer preview and revocation MCP tools use a configured OPNsense `profile`.
For a private CA, set `NYX_OPNSENSE_CA_CERT` to its PEM file on the Nyx process.

Set `NYX_WIREGUARD_PEER_APPROVAL` in the Nyx process environment to a private
operator-managed JSON file for the selected firewall. It contains `profile`,
`host`, `name`, `public_key` (the peer’s base64 WireGuard public key),
`servers` (an array of exact server UUIDs), `allowed_networks` (an array of
canonical CIDRs), and `enabled` (a boolean). Include `uuid` when targeting an
existing peer. For a private firewall CA, include `ca_cert_path` with the operator’s PEM file path. Without a UUID, Nyx identifies an existing match by both name
and public key before creating a peer. Keep the file outside source control.
Remove it or clear the environment setting to withdraw that authorization.

The apply tool accepts one optional boolean, `dry_run`. Setting it to `false`
applies the approved peer, reloads WireGuard and checks the public configuration
and service status. Fix overlapping or unverifiable peer networks before applying.

### Playbooks

Composed operations that select the correct backend from live topology signals (#140):

```bash
nyx port-forward --port 443 --target 10.0.40.10 --protocol tcp --label web
```

The playbook observes the NAT topology (`nyx topology`), selects the on-path
NAT router, and defers to that backend's plan/apply surface: OPNsense plans
and (with `--apply --dry-run=false`) creates the rule; the managed Omada
gateway returns a rule comparison and reports outstanding hardware verification; double-NAT or indeterminate topologies refuse with the
explanation. The same surface is exposed to agents as the
`plan_port_forward` / `apply_port_forward` MCP tools.

### Agent Workflow: Observe → Plan → Apply → Verify

nyx supports a closed loop for enforcing intent on Omada:

1. **Observe** — `run_audit` against a spec, or `omada_list_networks` / `omada_list_acls` / `omada_list_clients` to inspect controller state.
2. **Import** — `omada_import` builds a baseline intent spec from the controller (networks, policies, assertions).
3. **Plan** — `omada_plan` previews the ACL differences between the controller and a proposed spec. Nothing is changed.
4. **Apply (dry-run)** — `omada_apply_acl` with `dry_run=true` (the default) previews the mutation: outcome (`created`/`enabled`/`unchanged`) and the resulting rule state. Nothing is written.
5. **Apply (real)** — repeat with `dry_run=false` to create the rule or enable a disabled matching rule.
6. **Verify** — a real apply runs a targeted isolation audit of the changed endpoints (`post_audit=true` by default). Run `run_audit` again to confirm the whole spec still passes.

Safety rails:

- `omada_apply_acl` is **dry-run by default**; a real apply requires an explicit `dry_run=false`.
- Mutation is idempotent and limited to creating rules or enabling disabled matching rules. A conflicting rule with a different policy is rejected, and the agent is pointed at `omada_plan` to reconcile.
- Credentials come from environment variables (`OMADA_HOST`, `OMADA_CLIENT_ID`, `OMADA_CLIENT_SECRET`, `OMADA_SITE`), the Windows Credential Manager entry `nyx-omada-<host>` (Windows), or the encrypted store (`nyx credentials set omada`) — never from the spec itself — and never appear in tool output.
- A post-apply audit failure is reported but never fatal; the agent decides the next step from the evidence.

## Providers

nyx supports multiple network backends via a provider system. Vendors register at startup and expose vendor-specific commands.

### List Providers

```bash
nyx provider list
```

### Omada SDN

Omada provider supports Omada SDN controller 6.x. Pass your controller address (usually on your management VLAN):

```bash
# Example using the canonical management network (see docs/naming.md)
nyx omada info --host 10.0.11.20

# Generate spec from controller
nyx omada import --host 10.0.11.20 --client-id <client-id> --client-secret <client-secret>

# Import and audit in one step
nyx omada check --host 10.0.11.20 --client-id <client-id> --client-secret <client-secret> --spec examples/homelab.yaml

# Per-port observation: which port a device is on, port VLAN membership, LAN profiles
nyx omada uplink-info --host 10.0.11.20 --client-id <client-id> --client-secret <client-secret> --mac <device-mac>
nyx omada switch-ports --host 10.0.11.20 --client-id <client-id> --client-secret <client-secret> --switch-mac <switch-mac>
nyx omada lan-profiles --host 10.0.11.20 --client-id <client-id> --client-secret <client-secret>
```

Port profile **writes** (plan + apply, dry-run by default) are available as MCP tools `omada_plan_port` / `omada_apply_port_profile` only — the CLI exposes the read surfaces above.

Credentials can be passed via flags, env vars (`OMADA_HOST`, `OMADA_CLIENT_ID`, `OMADA_CLIENT_SECRET`), the Windows Credential Manager (entry `nyx-omada-<host>`, created with `cmdkey /generic:nyx-omada-<host> /user:<client-id> /pass:<client-secret>`), or the encrypted store (`nyx credentials set omada`).

If the controller presents a privately-issued certificate, pin it with `--ca-cert <pem>` instead of `--skip-tls-verify`.

### OPNsense

OPNsense provider supports info, import, check, and inventory. Use your OPNsense address (typically the LAN or a management IP):

```bash
# Example using the canonical management gateway (see docs/naming.md)
nyx opnsense info --host 10.0.11.1 --api-key <key> --api-secret <secret>

# Generate spec from OPNsense
nyx opnsense import --host 10.0.11.1 --api-key <key> --api-secret <secret>

# Import and audit in one step
nyx opnsense check --host 10.0.11.1 --api-key <key> --api-secret <secret> --spec examples/homelab.yaml

# Point-in-time inventory (interfaces, firewall rules, DHCP clients)
nyx opnsense inventory --host 10.0.11.1 --api-key <key> --api-secret <secret>
```

`nyx opnsense blocklist` has `list-tables`, `list <table> [--search <text>]`,
`references <ip>`, `unblock <table> <ip-or-cidr>`, and `flush <table>` commands.
The last two preview by default and execute only with `--confirm`. The API key
needs the **Diagnostics: PF Table IP addresses** privilege. The firewall may
persist removal from a configured static alias as well as its runtime table.

## Project Structure

```
nyx/
  cmd/nyx/              # CLI entry point
  internal/
    cli/                # Cobra command definitions
    models/             # Result envelope, report types
    intent/             # YAML spec loader and validation
    audit/              # Audit engine
    backends/
      nmap/             # Nmap subprocess wrapper
      system/           # Platform-specific system commands
      omada/            # Omada SDN client (low-level)
      batfish/          # Stub, planned for v2
    providers/          # Provider interface + registry
      omada/            # Omada provider (wraps backends/omada)
      opnsense/         # OPNsense provider
    mcp/                # MCP stdio server
    report/             # Output renderers
    recommendations/    # Failure analysis and remediation hints
    snapshot/           # Audit history and drift detection
    logger/             # JSON-lines rotating logger + PII-scrubbed export (~/.nyx/nyx.log)
    version/            # Single-source version constant
  examples/             # Example YAML specs
  testdata/             # Test fixtures
  .github/workflows/    # CI/CD
```

## Development

```bash
make build    # Build binary
make test     # Run tests (fast, no coverage)
make coverage # Run tests with coverage output
make check    # Full CI suite: gosec → vet → coverage → build
make vet      # Run go vet
make clean    # Remove built binaries and coverage.out
make release  # Cross-compile for all platforms
```

## Observability

Structured JSON-lines logs land in `~/.nyx/nyx.log` (rotating; `NYX_LOG_FILE`
/ `NYX_LOG_LEVEL` configure it). Opt-in OTLP export sends the same telemetry —
logs, traces, and metrics — to any OTLP/HTTP collector:

```bash
NYX_OTLP_ENDPOINT=http://localhost:4318 nyx audit --spec homelab.yaml
```

See [docs/observability.md](docs/observability.md) for the full configuration
surface, the emitted signals, and the security notes.

## Platform Support

| Platform | Status | Commands Used |
|----------|--------|---------------|
| Linux | Full support | `ip route`, `ip route get`, `ip addr show`, `ping -c -W`, `traceroute -n` |
| macOS | Full support | `netstat -rn`, `route -n get`, `ifconfig`, `ping -c -t`, `traceroute -n` |
| Windows | Full support | `route print`, `ping -n -w`, `tracert -d`, Go `net.Interfaces()` |

All three platforms cross-compile from any OS. Platform-specific code uses Go build tags.

## Distribution & Releases

Official binaries are published automatically on every `v*` tag via GitHub Releases.

```bash
# Build from source (recommended for development)
make build

# Or install via npm (once a release exists)
npm install -g nyx-audit-cli
```

The npm package (`nyx-audit-cli`) is a thin platform-aware wrapper that downloads the matching prebuilt binary from the GitHub Release.

See [CONTRIBUTING.md](.github/CONTRIBUTING.md) (or the release workflow) for the exact tagging process.

## License

MIT

`nyx topology map` and the MCP tool `network_map` return the same JSON map of
configured controller inventories. Select connections with repeatable
`--connection omada/home --connection opnsense/home` or MCP
`"connections": ["omada/home", "opnsense/home"]`. Omit the selectors to use
all configured profiles and environment-configured defaults. The report lists
devices, ports, SSIDs, VLANs and gateway interfaces. Each link carries its
source of evidence and one of `observed`, `inferred`, `ambiguous` or `missing`.
An unreadable collection appears in its source's `gaps`. An unknown observation
time appears as `null`.

UniFi OS consoles contribute adopted devices, reported ports and managed uplinks. Select the connection with `--connection unifi/home` or the `connections` argument to `network_map`. [UniFi adapter scope and credentials](docs/unifi-integration.md)

Set the same `logical_site` on connection profiles serving one physical site
to correlate LLDP chassis addresses and configured gateway addresses across
controllers. Each ungrouped connection has its own site. Opaque resource and
site handles identify entries within one report. `--detail` includes private
controller resource IDs, labels and addresses. MCP `include_detail` requires
`NYX_MCP_ALLOW_TOPOLOGY_DETAILS=true` in the server environment.

`nyx topology locate-client MAC` and MCP `client_location` (`mac`) report the
last observable managed switch port or wireless AP. They accept the same
connection selectors and detail controls as `network_map`. Current controller
associations with a resolved managed uplink can establish an attachment; a
client that is merely listed, or whose controller marks it inactive while an
uplink is still shown, is `unconfirmed` or `conflicting` and never located.
Evidence keeps the controller's last-seen value and the time it was read.
Client history, DHCP leases and firewall neighbor caches provide supporting
evidence. Expired entries and conflicting attachments retain their status. A switch downstream of the last
managed uplink can hide the physical port. Private detail includes observed
addresses, SSIDs and device labels.

`nyx topology plan-switch CONNECTION SWITCH-MAC POLICY-JSON` and MCP
`switch_port_plan` compare observed switch attachments against explicit port
roles. A policy specifies `management_vlan` and a `ports` array with `port`,
`role`, `native` and `tagged`. An access-port intent also supplies `client_mac`.
The preview protects infrastructure paths and retains reasons when an assignment
cannot be verified. Eligible rows include a revision. Pass it to the existing
`nyx omada apply-port-profile --expected-revision REVISION` or MCP
`omada_apply_port_profile` with `expected_revision`. A changed port configuration or downstream attachment
requires a new switch plan. After a real guarded apply, `--verify-client-mac` or
`verify_client_mac` adds the observed client attachment and DHCP lease to the
membership check. Unknown evidence remains visible.

`nyx topology capture-map NAME` saves a private map in the Nyx snapshot store.
Supply `--audit-snapshot` with a saved audit basename to include its declared
service policies and recorded enforcement evidence. `nyx topology map-drift
BEFORE [AFTER]` compares two captures or rereads the earlier connections.
MCP offers `network_map_capture` and `network_map_drift`. Drift reports opaque
resource references, source coverage and observation freshness. `--max-age`
controls how old evidence could be when each map was captured (default `24h`).
Saving over an existing name requires `--replace`.

`nyx topology performance PATH-JSON --interval 5s` and MCP `path_performance`
read the same selected path twice. Build the JSON array in path order from
`topology map` or `locate-client`. Each hop supplies its `connection`
(`provider/profile`) and `kind`. A `switch_port` takes `switch_mac` and `port`.
A `channel` takes `band` (`2g`, `5g`, `6g`), `channel` and optionally `ap_mac`
for radio interference. An `interface`, `gateway` or `shaper_queue` takes its
`name` (queue ID for a shaper). Results identify hops by their input position.
Both samples carry timestamps. Configured speed, current link state,
reported rate and counter-derived mean traffic rate are separate fields.
An idle link and a reset counter have distinct statuses. Throughput remains
unknown without an end-to-end transfer measurement. Repeat the same path,
interval and workload to compare a change.

`nyx topology --fingerprint` adds an architecture summary from the configured
Omada and OPNsense providers. It shows inferred enforcement and bridge roles,
observed managed upstream links, and VLAN gateway provider assignments. The
summary is based on controller inventory and uses provider names and VLAN IDs
for its reported topology. Incomplete reads leave roles or assignments unknown.
An `Edge:` line names the provider where the default route leaves the
configured providers, and says whether its next hop is the internet, a
private router nyx does not manage (you are looking at a branch), or not
observable. Each VLAN lists the providers that saw it, and a VLAN that no
inventory serves is reported as a warning: that is where nyx's visibility
ends.

`nyx topology --detail` (implies `--fingerprint`) also prints each segment's
subnet and gateway address, plus up to five probe candidates per segment:
hosts that the Omada client list or the OPNsense DHCP leases place inside it.
Candidates are unverified; nyx does not check that they are reachable. This
output contains private addresses, so it is opt-in and is never logged. The
MCP `topology` tool takes `fingerprint` and `include_detail`; `include_detail`
also requires the operator to set `NYX_MCP_ALLOW_TOPOLOGY_DETAILS=true`.

`nyx topology --matrix` (implies `--fingerprint`) adds the enforcement
matrix: for each ordered pair of VLANs, how many enabled rules name that
exact pair (allow/deny, per provider in JSON). Omada ACLs resolve through
their network endpoints, and OPNsense filter rules through interface net
macros and segment CIDRs. Rules with an `any` endpoint are counted
separately as wildcards, not spread across every pair. Endpoints that map
to no segment (IP groups, aliases, hosts) are counted as unresolved. Pairs
with no pair-specific rule are listed last as `omada_plan` candidates. The
matrix shows VLAN IDs only, and the MCP `topology` tool takes `matrix` with
no opt-in.

`nyx topology --draft-spec specs/draft.yaml` (implies `--detail` and
`--matrix`) writes a draft intent spec: one `vlan<id>` network per segment
with an observed subnet, a comment marking the segment this machine is
attached to, and commented probe and isolation suggestions taken from the
probe candidates and from pairs with no pair-specific rule. The draft is
written owner-only and is never overwritten unless you pass `--force`. It
contains private addresses, so keep it under the gitignored `specs/`
directory. Rename the networks and zones to their roles (see
`docs/naming.md`) before using it.
