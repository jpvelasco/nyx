# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.3] - 2027-01-01

**Patch release.** Nyx accepts MSYS-style file paths from Git Bash on Windows.

### Fixed

- **Windows file paths.** `nyx audit --spec /c/work/spec.yaml` now reads `C:/work/spec.yaml`. Nyx also resolves drive-letter paths in this form for output files, CA certificates, snapshot baselines, and SSH probe keys.

## [0.9.2] - 2026-12-28

**Patch release.** Dependency refreshes and CI hardening. No user-facing changes.

### Other

- **Dependency updates.** Refreshed `golang.org/x` modules in both the main module and the tools module, and bumped gosec to 2.31.
- **CI action updates.** CodeQL, Socket, Codecov, and golangci-lint (now v10) actions moved to current versions.
- **CI hardening.** Codacy coverage uploads no longer stall when auto-merge fires without a push run, macOS Codecov uploads run on Python 3.13, and coverage refreshes are allowed on main.

## [0.9.1] - 2026-12-11

**Patch release.** Publishes the v0.9.0 feature set to npm. The v0.9.0 GitHub archives shipped, but the npm publish stopped before the first platform package.

## [0.9.0] - 2026-12-11

**Feature release.** Nyx adds service diagnostics and Omada port-forwarding changes. The npm launcher now installs its binary through a platform-specific package.

### New Features

- **Service diagnostics.** `nyx service-triage` and MCP `service_triage` report ICMP, TCP, and optional HTTP health checks separately for one service. Operators can also request read-only host and container-network evidence from a selected host or probe.
- **Omada port forwarding.** Preview, create, update, enable, disable, or delete a port-forwarding rule on supported Omada 6.3 controllers.
- **Omada inventory and DHCP reservations.** Inventory reports device status and switch-port runtime details. Operators can inspect a client's DHCP reservation and preview a change. Applying the reservation still requires the controller UI.
- **OPNsense firewall log statistics.** Metadata-only MCP responses include counts by firewall action.

### Changed

- **npm installation.** `nyx-audit-cli` now installs a version-matched binary through an optional dependency for Linux, macOS, or Windows on x64 or arm64. This removes the postinstall download and archive extraction.

### Fixed

- **Controller connections and credentials.** MCP diagnostic and maintenance reads honor per-call TLS settings. Provider imports omit secrets from the generated spec header, and the Omada NAT commands honor provider flags.
- **Inventory and topology accuracy.** Omada resolves effective switch-port membership, reads WLAN-scoped SSIDs, and distinguishes cached client records from current associations. Topology inference accounts for management routing, and OPNsense firewall rule details decode correctly.

## [0.8.1] - 2026-11-26

**Patch release.** Fixes controller TLS options in MCP and Omada response decoding.

### Fixed

- **MCP controller connections.** `run_audit`, `plan_segment`, and `opnsense_plan_wireguard_peer` now accept `ca_cert_path` and `skip_tls_verify`. Certificate verification stays on by default. Playbook tools also respect the selected provider profile.
- **Omada DHCP and client topology.** Gateway DHCP reads accept numeric or text lease durations and preserve formatted durations. Client topology reads accept numeric node types and uplink ports as well as their existing text forms.

## [0.8.0] - 2026-11-25

**Feature release.** Nyx can map a network across controllers, plan VLAN and switch-port changes, and test whether traffic follows the intended policy from a probe in the source VLAN.

### New Features

- **Network map and client location.** `nyx topology map` and MCP `network_map` combine observations from named Omada, OPNsense, and read-only UniFi connections. The map identifies inferred links and gaps. Client lookup traces a device to its last observable switch port or access point.
- **VLAN and switch-port changes.** Preview a routed IPv4 segment across OPNsense and Omada with `nyx segment plan`. Apply can assign the gateway, protect management access, provision a Dnsmasq range, and verify the result from a declared probe. Separate port plans recheck attachments before a VLAN change.
- **Service-level isolation checks.** Test a specific source, destination, and service from a declared probe with a positive control. Inspect cross-VLAN discovery exceptions, DHCP and IPv6 settings, and the order of scoped firewall and ACL rules.
- **Performance and drift.** Sample a selected client path, compare saved network maps, and use controller diagnostics from MCP to investigate changes.
- **Gateway and device administration.** Preview Omada NAT changes against the selected site's inventory, inspect pending adoption and staged firmware, and apply approved OPNsense WireGuard peer changes with configuration readback.

### Verification

- **Hardware coverage.** Physical AP enforcement, Omada NAT writes, and device adoption and firmware operations have outstanding hardware checks. See #380, #386, and #388 for the verified scope of each feature.

## [0.7.1] - 2026-11-21

**Patch release.** Publishes the 0.7.0 feature set. The v0.7.0 tag failed its release verification and was never published, so 0.7.1 is the first release that includes the changes listed under 0.7.0.

### Fixed

- **Release verification.** Restore the gosec annotations that the release gate (`make check`) requires on the nmap launcher, the Omada log-export write, and a best-effort Omada logout.

## [0.7.0] - 2026-11-21

**Feature release.** Topology fingerprinting maps an unfamiliar network: segment coverage, the internet edge, probe candidates, a segment-pair enforcement matrix, and a draft intent spec. It adds Omada operations (event logs and archive export, firmware lifecycle and managed upgrades, site-config drift, WLAN optimization diagnostics, attack-defense visibility) and OPNsense firewall visibility (firewall logs, rules and aliases, pf states, runtime blocklists). It also adds ACL drift and WLAN schedule audit checks, plus explicit nmap discovery probe sets.

### New Features

- **Topology fingerprint.** `nyx topology --fingerprint` infers each configured provider's role (enforcer, bridge observer, managed upstream), maps VLANs to providers, flags segments that only one provider observes, and names the internet edge. `--detail` adds segment CIDRs and inventory-backed probe candidates and stays local-only (MCP requires `NYX_MCP_ALLOW_TOPOLOGY_DETAILS`). `--matrix` counts enforcement rules per segment pair and lists the pairs no rule names. `--draft-spec <file>` writes an owner-only draft intent spec with commented probe and isolation suggestions.
- **Omada operations.**
  - Site event logs: `nyx omada logs`, plus `logs export` for the controller's site log archive.
  - Per-AP channel inventory: `ap-channel-info`.
  - mDNS repeater inventory.
  - Device firmware lifecycle status and controller firmware staleness checks.
  - Confirmed single-device managed firmware upgrades with readback verification.
  - Site configuration snapshots and drift: `site-config snapshot` / `drift`.
  - WLAN optimization history diagnostics.
  - Attack-defense runtime visibility, with a confirmed single-client unblock.
- **OPNsense firewall visibility.**
  - Firewall logs and grouped statistics, with filters and cursor paging.
  - Firewall rules, categories, and alias members in inventory. Detailed output is opt-in, and MCP requires operator authorization.
  - pf state queries and capacity diagnostics. State deletion, scoped kills, and flushes require confirmation.
  - Runtime blocklist inspection, with preview-by-default unblock and flush.
- **Audit checks.** `acl_drift` compares declared policy names with Omada or OPNsense rule inventories. `wlan_schedule_liveness` verifies that an Omada WLAN optimization schedule is actually running and reports why when it is not.
- **Per-segment edge model.** Spec networks declare their firewall and NAT provider (and optionally an observer). Segment-bound `acl_check` and `nat_check` route through the declared edge.
- **Explicit discovery probe sets.** `nyx discover --probes auto|arp|icmp|default` selects ARP for attached subnets and politely paced ICMP for routed ones, and the summary counts unresponsive addresses.

### Fixed

- **OPNsense compatibility.**
  - Decode 26.x routing and pf statistics responses.
  - Select the active DHCP lease backend (Dnsmasq or Kea).
  - Report exact API page privileges for denials.
- **Omada compatibility.**
  - Decode 6.3 nested DHCP guard flags.
  - Distinguish unregistered, forbidden, and edition-limited Open API errors.
- **Audit accuracy.**
  - Local isolation checks bind to the source network on multihomed runners.
  - Remote probe output is withheld from evidence and recorded as byte counts.
  - Latency verdicts use the median reply time, so one outlier no longer fails a link.
- **Credential store.** Retry a transient `ENOENT` when concurrent processes create the store lock file.
- **Output safety.** Controller- and device-supplied text (mDNS, ACL names, firewall logs, WLAN messages, MCP event content, probe-candidate hostnames) passes through one shared sanitizer that removes terminal escapes, bidirectional overrides, and line separators.

### Verification

- **CI coverage.** macOS runs on every pull request. nmap and dig are installed on all three OSes, with raw-socket capabilities on Linux. Previously skipped nmap, DNS, discovery, probe-agent, and credential tests now run and assert real behavior.

### Other

- `golang.org/x/crypto` 0.59.0.

## [0.6.2] - 2026-11-15

**Patch release.** Restores Windows npm installation from PowerShell 7 environments.

### Fixed

- **Windows npm installation.** Extract release binaries without loading an incompatible PowerShell archive module, and report extraction failures instead of a misleading missing-binary error.

### Verification

- **Installer regression coverage.** Exercise Windows ZIP and Unix tar.gz extraction, quoted paths, binary contents, executable permissions, and cleanup.

## [0.6.1] - 2026-11-15

**Patch release.** Improves probe safety and result accuracy, tightens spec validation, and reorganizes audit and provider services.

### Fixed

- **Probe host-key verification.** Verify SSH probe host keys against `known_hosts` before connecting.
- **Remote port checks.** Evaluate every requested port instead of stopping before all targets are checked.
- **Audit and drift results.** Surface MTU backend errors in network-health verdicts and preserve probe-runner identity when matching drift findings.

### Changed

- **Spec validation.** Reject unknown YAML fields and DNSSEC expectations that probe runners cannot evaluate.

### Other

- **Internal refactoring and dependencies.** Split the audit, Omada, and OPNsense service implementations into domain files; update CodeQL and Go dependencies and align the MCP test server timeout with production.

## [0.6.0] - 2026-11-04

**Feature release.** The MCP server gains a loopback HTTP transport (streamable HTTP + bearer auth); telemetry can be exported to any OTLP collector; a port-forward playbook routes NAT mutations by live topology; Omada NAT plan/apply ships as an honest, evidenced hold.

### New Features

- **MCP HTTP transport.** `nyx mcp serve --transport http` speaks MCP streamable HTTP per `docs/mcp-http.md`: loopback-only bind (`--bind` refuses non-loopback; the `127.0.0.1:0` default prints the bound address to stderr), a bearer token (`NYX_MCP_TOKEN`, or a generated token printed once) that gates every request before method dispatch, one `Server` per session with a 30-minute idle timeout, and the same tool surface, result shapes, and credential resolution as stdio.
- **OTLP telemetry export.** `NYX_OTLP_ENDPOINT` (an explicit `http(s)://` OTLP/HTTP base URL) exports the same log records as the rotating file, one trace span per audit run plus one per assertion, and two metrics (`nyx_audit_assertions_total{type,status}`, `nyx_audit_run_duration_ms`) to any collector; `NYX_OTLP_HEADERS` carries collector auth. All signals share the PII-safe resource; unset leaves the file log as the whole pipeline. See `docs/observability.md`.
- **Omada NAT plan/apply (evidenced hold).** `omada_plan_nat` / `omada_apply_nat` (and `nyx omada plan-nat` / `apply-nat`) implement the NAT mutation surface over the Open API, which has no live-site NAT write path: both return outcome `refused` with before/after evidence and the write-surface explanation (configure via the controller UI, or use the OPNsense provider), with OPNsense-shaped request validation so an invalid request errors instead of refusing.
- **Port-forward playbook.** `nyx port-forward` and `plan_port_forward` / `apply_port_forward` plan or apply a port-forward rule on the backend that owns the egress-path NAT, selected from the live topology report: OPNsense on-path routes to its NAT write path (dry-run default preserved), the managed Omada gateway routes to the honest hold, and double-NAT or indeterminate topologies refuse with an explanation. The plan output carries the decision trail (topology roles, on-path flags, risk) plus the delegated outcome and evidence.

### Changed

- **Topology reports expose per-device `on_path` membership** so consumers select NAT owners from the egress path only.

### Fixed

- **Credential store hardening.** Store initialization, cross-process writes, and key handling are hardened, with platform file locks (Windows + Unix) guarding the store file.
- **Log injection guards.** Omada operation log fields and MCP `tool_call` records strip CR/LF (CodeQL `go/log-injection`), and text log export redacts nested sensitive keys before flattening.
- **CLI init.** A failed `init` no longer truncates an existing output spec.
- **Isolation checks.** Documented endpoint forms resolve correctly and ping errors are reported as errors, not isolation failures; explicit `expect` enums for `isolation`, `port_check`, and `acl_check` are validated.
- **Probe and health.** Context cancellation and a deadline bind to the SSH handshake; probe-run `network_health` assertions evaluate declared thresholds; DNSSEC verdicts stay visible (including `dig` header status); failed or canceled MTU probes report unknown instead of an invented 576.
- **Provider accuracy.** OPNsense mutation lookups are UUID-authoritative with comparisons covering writable fields; DHCP/Unbound planning compares effective requested values; Omada LAN/SSID no-op comparisons cover every writable field; named ACL matches verify endpoint coverage before passing.
- **Recommendations.** Probe-verified isolation breaches classify into the right category.
- **Topology.** Unknown NAT roles no longer report as no double-NAT risk.
- **Snapshot.** Collision suffixes order chronologically for listing, latest, and rotation.
- **npm installer.** The wrapper requires the matching platform checksum before installing release bytes.
- **MCP schemas.** Provider schemas no longer require `host` and advertise `toggle_disable`.
- **Credential errors.** Malformed `--set` argument values are never echoed in error messages.

### Documentation

- `docs/observability.md` documents the OTLP configuration surface, emitted signals, and security notes; the AGENTS.md PR-template standard is adopted and the required checks documented.

### Other

- Go toolchain and CodeQL action bumps, dependabot gomod group (go-winio 0.6.4, cobra 1.10.2, pflag 1.0.9), LF renormalization.

## [0.5.3] - 2026-10-23

**Patch release.** Updates the Go toolchain and release tooling; no application source changes.

### Fixed

- **Certificate verification.** Builds now use Go 1.26.10, which includes the standard-library fix for distrusting compromised intermediate certificates (GO-2026-6809).
- **Trusted npm publishing.** The release workflow pins npm 11.21.0 to satisfy trusted-publishing requirements.

### Other

- **CI and release dependencies.** Updates CodeQL actions to 4.39.0, GoReleaser action to 7.3.0, upload-artifact to 7.0.2, and download-artifact to 8.0.2.

## [0.5.2] - 2026-10-11

**Patch release.** Security hardening: input-validation guards on probe/DNS/ping targets, hardened text log export, and CI/dependency pinning.

### Changed

- **Rejection of command-option-shaped probe and DNS targets.** A shared validator (`internal/intent/host.go`) rejects targets, queries, and servers that are option-shaped (leading `-`/`+`/`@`) or not a valid IP/hostname — wired into spec validation (`dns_check` query+server, `network_health` target) and backend entry points (health `PingCheck`/`ProbeMTU`, dns resolve/CheckDNSSEC).
- **Release workflow hardening.** `release.yml` SHA-pins checkout/setup-go/setup-node; `contents:write` and `id-token:write` move from workflow level into the release job.
- **Toolchain and dependency bumps.** Go 1.26.9; otel v1.47.0, otelslog v0.21.0, x/crypto v0.58.0, x/net v0.61.0, x/sys v0.49.0, x/term v0.47.0. govulncheck: 0 reachable vulnerabilities.

### Fixed

- **Ad-hoc ping targets rejected before reaching the binary.** A `checkPingTarget` guard (shared, called at the top of each platform `Ping` on Windows/Linux/Darwin) rejects empty targets, option- or path-shaped prefixes (leading `-` or `/`), embedded whitespace, and NUL bytes — covering `nyx ping`, `verify-isolation --to/--from`, and MCP `ping_target`/`verify_isolation`. The guard holds on its own (no `--` separator; Windows `ping.exe` lacks one); IPv6 zone targets (`fe80::1%eth0`) stay valid.
- **Text log export can't forge lines.** `nyx logs export --format text` now quotes the message and every field value, so an entry carrying an embedded newline or `=` can no longer forge an extra line or `k=v` field in the artifact (CodeQL `go/log-injection`).

### Other

- codecov-action 7.0.0 → 7.1.1; codeql-action 4.37.9 → 4.38.3 (init/autobuild/analyze bumped together — the three steps must share one version; supersedes the single-action dependabot PRs).
- Suppressed Codacy least-privilege false positives on test-only 0700 dir creation (seendb + snapshot tests); allowlisted the generated `.codacy` semgrep ruleset in `.gitleaks.toml`.

## [0.5.1] - 2026-09-08

**Patch release.** Restores npm publish for the 0.5.0 feature set.

### Fixed

- **npm publish auth.** The v0.5.0 release workflow dropped `actions/setup-node` (registry-url + trusted-publisher OIDC), so `npm publish` failed with `ENEEDAUTH` after GitHub assets were already uploaded. This release restores that step and publishes `nyx-audit-cli@0.5.1` against the new tag. GitHub binaries for v0.5.0 remain valid; install from npm with `0.5.1`.

## [0.5.0] - 2026-09-08

**Feature release.** OPNsense grows a full observe + write loop (VLAN, filter, Unbound, WireGuard, DHCP); Omada adds LAN/SSID/DHCP surfaces; the CLI now exposes every MCP mutation (dry-run default); the credential vault finishes interactive set, live verify, and `credentials_status`.

### New Features

- **CLI extras for every MCP mutation.** `nyx omada` / `nyx opnsense` gain plan/apply subcommands for ACL, port profiles, LAN, SSIDs, NAT, VLANs, filter/aliases, Unbound overrides, and DHCP. Writes stay dry-run by default. Named-tool parity is a CI gate.
- **OPNsense DHCP plan/apply.** Detects the running backend (Dnsmasq or Kea) before write; plan/apply ranges, static hosts, and reservations; reconfigure on real apply; refuse when neither backend is running.
- **OPNsense Unbound observe + host-override write.** Settings, listening interfaces, overrides, and service status, plus idempotent plan/apply (dry-run default, reconfigure on apply).
- **OPNsense WireGuard observe.** Server list, peers, and service status. Private keys are never stored. A missing plugin is silent; a 403 degrades inventory.
- **OPNsense VLAN + bridge-member plan/apply.** Create/update/delete VLAN devices and update bridge members, then reconfigure. Always states the assign/IP gap (the public API cannot assign optN or set addressing).
- **OPNsense MVC filter + alias plan/apply.** Create/update/delete filter rules and aliases, then apply/reconfigure. Isolation writes stay alias-aware.
- **OPNsense observe: bridges, interface settings, Dnsmasq, pf, routes, services, gateways, Kea.** Inventory and MCP tools for the remaining 26.x observe surface. Lease fallback is now Dnsmasq → Kea → ISC dhcpd.
- **Omada LAN network plan/apply.** Create/update/delete site LAN networks including DHCP posture (`omada_plan_lan` / `omada_apply_lan`, dry-run default).
- **Omada WLAN groups + SSIDs.** Observe groups/SSIDs; plan/apply SSID create, update, or delete (VLAN rebind, enable, security). Dry-run default.
- **Omada DHCP + client-path observation.** Gateway leases, pool/posture, snooping, multicast, POST-only client link topology, and a composed DHCP/VLAN path detective.
- **Credential vault remainder.** Interactive `nyx credentials set` on a TTY (secrets un-echoed), `nyx credentials verify --live` for omada/opnsense/probe, and MCP `credentials_status` (presence + completeness, never values).
- **OPNsense Windows Credential Manager overlay.** Same fill-only layer as Omada (`nyx-opnsense-<host>`), between env vars and the encrypted store.
- **`--ca-cert` hint on unknown-authority TLS failures.** CLI points at pinning instead of only `--skip-tls-verify`.

### Changed

- **CLI/MCP surface split now includes mutations.** Capability parity remains; a second gate requires every `omada_*` / `opnsense_*` plan/apply tool to have a CLI extra.

### Fixed

- **OPNsense isolation observe.** Import keeps pass and block, resolves alias names onto imported networks, and CheckACL matches listed rules instead of a stub.
- **OPNsense NAT apply actually hits the dataplane.** Mutations commit via `firewall/filter/apply`.
- **OPNsense paged searches.** Filter, NAT, and alias reads walk the 26.x page envelope.
- **Double-NAT verdict counts only the egress path.** Per-device NAT config that is not on the actual egress no longer inflates `double_nat`.
- **Omada switch-port linkSpeed is configured, not negotiated.** Overview speed/duplex are Auto/enum settings; negotiated link state is not on the Open API.
- **OPNsense CLI `--api-key` / `--api-secret` flags.** Match `nyx topology` and the env-var names.

### Documentation

- Privilege matrix for commands and assertion types; snapshot baseline with no path uses the latest saved snapshot.
- README Go version aligned with `go.mod` 1.26.8.
- MCP HTTP transport design (auth, binding, session). Omada research note on reducing gateway client-discovery SYN traffic.

### Other

- Release workflow refuses to re-cut an already-published npm version.

## [0.4.1] - 2026-09-04

**Patch release.** No user-facing behavior changes from 0.4.0.

### Fixed

- **npm install reliability.** The v0.4.0 cut left the `nyx-audit-cli` npm package embedding checksums for the first build's binaries while the GitHub release hosted a later rebuild's bytes, so `npm install -g nyx-audit-cli` failed its postinstall checksum verification. This release republishes the npm package against the binaries actually hosted at the v0.4.1 tag.

## [0.4.0] - 2026-09-03

**Feature release.** Omada moves fully to the official Open API with per-port / VLAN-profile plan+apply; OPNsense gains read-only inventory plus a NAT mutation pair; structured logging moves to an OpenTelemetry substrate with a PII-scrubbed `logs export`.

### New Features

- **Omada per-port observation + VLAN profile plan/apply.** Five new MCP tools (`omada_get_uplink_info`, `omada_list_switch_ports`, `omada_list_lan_profiles`, `omada_plan_port`, `omada_apply_port_profile`) cover per-port VLAN membership — uplink cable lookups by MAC, per-port connection/mode/profile binding, site LAN profiles, and an idempotent find-or-create-then-bind mutation (dry-run by default, before/after port evidence). CLI exposes the read surfaces as `nyx omada uplink-info --mac`, `switch-ports --switch-mac`, and `lan-profiles`; plan/apply stay MCP-only, like the ACL pair.
- **OPNsense inventory + NAT mutations.** Read-only inventory tools (info, interfaces, firewall rules, DHCP clients, port-forward / one-to-one / source-NAT rules, aliases, NAT facts) with a dual-backend DHCP lease route, plus the `opnsense_plan_nat` / `opnsense_apply_nat` mutation pair (read-only preview / apply).
- **Omada moves to the official Open API.** Client-credentials token mint replaces the internal v2 cookie session — the internal v2 API is fully cut — with reads and per-scope ACL writes on the `/openapi/v1` wire and automatic re-login on session expiry.
- **Topology + double-NAT detection foundation.** Read-only detection groundwork for topology and double-NAT scenarios.
- **MCP provider credentials via env vars + store.** Provider MCP tools resolve credentials as tool args → env vars → (Omada) Windows Credential Manager → encrypted store, matching the CLI resolution order.
- **Windows Credential Manager fallback (Omada, CLI).** Omada credential resolution now checks the Windows Credential Manager (`nyx-omada-<host>`) before the encrypted store.
- **`nyx mcp config`.** Prints a ready-to-paste agent-harness config block (mcpServers JSON or mcp_servers TOML) for the stdio MCP server, with `--harness`, `--command`, and `--write` (0600); credential env-var names render from canonical lists so the snippet can't drift from the resolution order.
- **`nyx logs export`.** Exports the rotated log set as a self-describing artifact (JSON-lines or text) for bug reports, with `--since` / `--level` / `--cmd` / `--last` filters and PII scrubbing by default (`--no-scrub` opts out with a warning).
- **OTel-based structured logging.** The slog substrate is rebuilt on the OpenTelemetry `otelslog` bridge with an SDK log provider; per-run trace IDs correlate lines across CLI and MCP, and both entry points flush on exit.

### Changed

- **CLI/MCP surface split is now explicit and guarded.** A parity test asserts every advertised provider capability is reachable on both surfaces; wiring a capability to only one fails CI.
- **Refactors.** MCP `tools/call` routes through a handler table; `ValidateSpec` split into section validators.

### Fixed

- **Omada 6.2.x inventory gateway resolution**, with `--debug` threaded on every provider surface.
- **OPNsense road-test defects.** Inventory `--debug` and import health assertions; 26.x `interfaces_info` rows shape decoded; system info read from the Dashboard-privileged endpoint; outbound NAT read endpoint; import degrades gracefully on a stable privilege 403.
- **TLS options forwarded into the audit engine** for `check` on both providers.
- **Inventory warnings rendered once** — CLI stderr owns them.
- **Omada wire-shape fixes.** Official `/openapi/v1/{omadacId}` base path order, integer `purpose` shape on lan-networks, `bindingType` on switch-scope ACL creates.

### Documentation

- CLI/MCP surface split documented and guarded; Omada Open API cutover contract, research notes, and migrated docs synced into AGENTS.md.

### Other

- Public-facing RFC1918 examples replaced with the canonical 10.0.11.x vocabulary.
- Codacy analysis CLI configuration adopted; test fixtures cleared of Codacy security findings.
- Dependency bumps: `github/codeql-action` 4.37.6 → 4.37.9 (init/autobuild/analyze), `actions/checkout` 7.0.0 → 7.0.1.

## [0.3.2] - 2026-08-18

**Patch release.** No user-facing behavior changes.

### Fixed

- **npm install reliability.** Corrected the binary checksums shipped with the `nyx-audit-cli` npm package so `npm install -g nyx-audit-cli` completes cleanly across all platforms.

## [0.3.1] - 2026-08-18

**Patch release.** Release-pipeline fix only; no user-facing behavior changes from 0.3.0.

### Changed

- **Release pipeline hardened.** The npm publish step is decoupled from GoReleaser's exit code (a `422 already_exists` on pre-existing release assets no longer strands npm), and a new asset-verification gate requires all 7 release artifacts (6 platform archives + `checksums.txt`) before the npm package is embedded and published.

### Other

- The manually published `nyx-audit-cli@0.3.0` npm package (published outside CI, without SLSA provenance attestation) was unpublished and replaced by `nyx-audit-cli@0.3.1`, published through the CI pipeline with full provenance.

## [0.3.0] - 2026-08-18

**Feature release.** Omada 6.x workflow, MCP agent tools, encrypted credential store, and structured logging.

### New Features

- **Omada 6.x unified ACL API.** The Omada client now speaks the 6.x unified ACL endpoint — reads via the required `type` query (`0` gateway, `1` switch, `2` EAP) and the full switch-ACL write surface (`CreateACLRule`, `UpdateACLRule`, `DeleteACLRule`), with decoding aligned to the live 6.x wire.
- **Omada network inventory + `acl_check` enforcement.** `omada import` builds a baseline spec from live inventory; `acl_check` assertions verify enforcement against the controller.
- **`omada_apply_acl` MCP tool.** The single mutation surface — `create` or `enable`, idempotent (matches existing rules by from/to network names), dry-run by default, with a built-in post-apply isolation audit of the changed endpoints.
- **`omada_plan` MCP tool.** Read-only ACL diff preview — previews what `omada_apply_acl` would change without touching the controller.
- **MCP observation tools.** Read-only tools for both providers: Omada (networks, ACLs, clients, info), OPNsense (info, interfaces, firewall rules, DHCP clients).
- **`nyx omada-clients` inventory CLI.** Groups live Omada clients for review before import.
- **Encrypted-at-rest credential store.** New credential store with CLI commands; sibling key path is constrained.
- **Structured logging.** slog-based structured logging with per-run trace IDs.
- **Typed probe errors + doctor checks.** SSH handshake failures return typed, actionable errors (`HostKeyError`, `AuthError`, `TransportError`), and `nyx doctor --spec` / MCP `run_doctor` emit a per-probe reachability check.

### Changed

- **Naming and PII boundary.** Canonical generic naming vocabulary and PII boundary rules documented; all machine-specific data removed from tests, docs, and examples.
- **Agent-loop docs.** The observe → import → plan → apply → re-audit workflow and its safety rails are now documented.
- **CI hardened to fleet standard.** 3-OS test/build matrix with `-race`, Codacy blocking on findings, Codecov upload via OIDC, macOS legs on PRs, gosec/Trivy/CodeQL/Socket/vuln gates.

### Fixed

- **`nyx init` / OPNsense import default to polite scan mode.**
- **Isolation verdicts require the runner inside the source zone.** Local (non-probe) isolation results are only definitive from the source zone; otherwise the engine emits "unverifiable"/"unconfirmed" instead of a hard violation. Closed-port and partial-scan semantics corrected.
- **Exit-code contract across CLI and MCP.** All commands now honor the documented exit codes (0 pass, 1 fail, 2 execution error, 3 warnings).
- **`nyx init` real host counts + virtual adapter skip.** Discovery reads real host counts and skips virtual/host-only adapters.
- **DNS backend.** Honors the network parameter and explicit server ports in resolver dial; stable TCP fallback for truncated responses.
- **Snapshot/drift.** Baseline fallback to the most recent saved snapshot, unique filenames, skip transitions never count as drift improvement or degradation, drift disambiguators populated.
- **Recommendations engine.** Recommendations now reach JSON output; failures classified by CIDR/IP targets; honors real `Expected` keys with deterministic zones.
- **Omada client hardening.** Retries with backoff, automatic single re-login on session expiry, concurrency safety, paged fetch caps with page-repeat detection, site-ID resolution for `acl_check`.
- **Windows probe/doctor.** SSH agent named pipe, locale-independent ping, no-home doctor panic fixed.
- **OPNsense client.** Real API endpoints, error surfacing, pagination.
- **`network_health` dead-host handling.** Dead hosts fail the assertion instead of erroring the run.
- **Traceroute hop validation.** Hops without timing samples are rejected.

### Verification

- Focused coverage raised across the codebase: mcp 91.6%, logger 92.5%, nmap 89.2%, health 93.8%, dns 78.4%, cli 81.9%, opnsense provider 98.2%, omada provider 98.6%, omada backend 97.7%, plus probe SSH, seendb, and system backend coverage; audit integration scan targets shrunk to keep the suite under ~2 minutes.

### Other

- Go toolchain bumped to 1.25.13 (stdlib CVEs), CI action dependency bumps, and `internal/backends/batfish` documented as an unwired v2 placeholder.
- Test-only: `httptest` fixture writes consolidated into a single `testutil.WriteBody` helper.

## [0.2.8] - 2026-06-18

**Patch release.** Improves first-run experience by clarifying that nyx never needs sudo/root, and by surfacing an actionable error when `audit` is run against a spec file that doesn't exist yet.

### Fixed

- **No-sudo clarification in install hint.** `nyx doctor` now appends a platform-aware note ("no sudo required" / "no admin required") to the nmap install hint, so users who followed the `sudo apt install nmap` instruction don't carry that sudo habit into running `nyx` itself.
- **No-root note in nmap PASS output.** When nmap is found, `nyx doctor` now shows `(no root/admin needed to run nyx)` in the pass line, reinforcing the message after install.
- **Actionable error for missing spec file.** `nyx audit --spec <file>` now detects when the spec file doesn't exist and returns a structured error with the exact `nyx init --output <file>` and `nyx audit --spec <file>` commands to fix it, instead of a raw OS error.

## [0.2.7] - 2026-06-17

**Patch release.** Fixes a broken install on npm 9+ / Ubuntu 26 where `allow-scripts` blocks the postinstall binary download, plus several engine and backend bug fixes from recent refactors.

### Fixed

- **npm allow-scripts broken install.** On npm 9+ (default on Ubuntu 26+), the postinstall script that downloads the Go binary is silently skipped, leaving `nyx` installed but non-functional. `run.js` now detects the missing binary and runs `install.js` on first invocation. Root-owned global installs (via `sudo npm install -g`) print a clear recovery command instead of crashing with `EACCES`.
- **Engine panic recovery.** Added recover in the engine goroutine so a panicking assertion no longer kills the whole audit run.
- **buildLookup key collision.** Snapshot drift lookup keys now include ports/query as a disambiguator, preventing false "fixed" or "new" drift entries when multiple assertions share the same target.
- **Engine concurrency guard.** Prevents double-invocation of the audit engine in concurrent contexts.
- **seendb error visibility.** Errors from seendb operations are now surfaced rather than silently dropped.
- **Omada version check.** The Omada client now validates the controller API version before making authenticated calls.
- **resolveRuleEndpoint empty string.** Fixed a case where an empty-string endpoint was returned instead of an error.
- **OPNsense resource leak.** Response body was not closed after use in the OPNsense client; fixed.
- **NmapCheck no-op.** NmapCheck was a no-op in certain code paths; wired correctly.
- **gosec G104 in OPNsense client.** `Body.Close()` return values in error paths are now explicitly annotated as unactionable.

### Changed

- **CLI/MCP deduplication.** `check_routes` and `check_vpn` CLI commands now route through `CheckService`; MCP `run_doctor` uses shared helpers from the service package, eliminating duplicated logic.
- **Backend interface.** Engine now uses a `backends.Backend` interface for testability.
- **CIDR matching extracted.** `matchNetworks` helper consolidates duplicated CIDR-matching logic across `localRunnerContext` and `pickBestInterface`.

## [0.2.6] - 2026-06-15

**Patch release.** Removes accidentally committed IDE harness artifacts and tightens gitignore.

### Other

- **Remove Grok MCP artifacts.** Delete `mcps/grok_com_github/` (44 JSON files) that were IDE harness output, not part of nyx.
- **Tighten gitignore.** Ignore `mcps/`, `agent-tools/`, `terminals/`, `.remember/`, `.claude/` to prevent future accidental commits.
- **Genericize test strings.** Remove machine-specific comments and probe username from tests.

## [0.2.5] - 2026-06-14

**Patch release.** Fixes CodeQL parse errors in the npm install/run shims.

### Fixed

- **npm shim shebang order.** Move `#!/usr/bin/env node` to line 1 in `npm/install.js` and `npm/run.js` so CodeQL's JavaScript extractor no longer reports syntax errors.

## [0.2.4] - 2026-06-14

**Patch release.** Publishes the npm package README and expanded registry metadata.

### Added

- **npm README.** Install, quickstart, badges, assertion overview, MCP setup, and vendor integration docs on [npmjs.com](https://www.npmjs.com/package/nyx-audit-cli).

### Changed

- **GitHub README.** npm badge, install link, and npm-first quick start.
- **npm package metadata.** Expanded description and SEO keywords.

## [0.2.3] - 2026-06-14

**Patch release.** First npm publish fully automated via GitHub Actions OIDC (trusted publisher for `nyx-audit-cli`).

## [0.2.2] - 2026-06-14

**Patch release.** Renames the npm package so publishing works under `devrecon` without the `@nyx` org.

### Changed

- **npm package name.** `@nyx/cli` → `nyx-audit-cli` (unscoped; `nyx-cli` is taken on the registry). Install via `npm install -g nyx-audit-cli`.

## [0.2.1] - 2026-06-14

**Patch release.** Fixes the release workflow so the npm shim publishes (package was still `@nyx/cli`, which never succeeded).

### Fixed

- **embed-checksums.js.** Move `#!/usr/bin/env node` to line 1 — a nosemgrep comment above the shebang caused Node to throw `SyntaxError` in CI, blocking npm publish for v0.2.0.

## [0.2.0] - 2026-06-14

**Feature release.** First `@nyx/cli` npm publish, secure-by-default TLS/SSH verification, and engine/provider hardening since v0.1.0.

### Added

- **npm distribution.** GoReleaser builds plus GitHub Actions OIDC publish — install via `npm install -g @nyx/cli`; postinstall downloads the matching binary with embedded SHA-256 verification.
- **Gosec in CI and locally.** `make gosec` and `make check` (gosec → vet → test → build) catch security findings before push.
- **Secure-by-default TLS.** Omada and OPNsense verify TLS certificates by default; opt out with `--skip-tls-verify` or supply a custom CA via `--ca-cert`.
- **Secure-by-default SSH.** Probes verify host keys by default; opt out with `--skip-host-key-verify` or `skip_host_key_verify: true` per probe in the spec.

### Changed

- **Release pipeline.** Replaced hand-rolled release steps with GoReleaser, cross-platform archives (including Windows ARM64), and checksum embedding in the npm shim.
- **Codacy toolchain.** Refreshed rules and tool configs; tuned ignores for the npm shim and build scripts.

### Fixed

- **Audit engine.** Load SeenDB once at `Run()` instead of per-discovery; handle `int` and `float64` host counts in `Observed`; log gateway ACL fetch errors instead of swallowing them.
- **Recommendations engine.** Handle `int` type for `Observed["total"]` after nmap backend change (was silently misclassifying subnet_discovery failures).
- **nmap backend.** Build `Observed` maps directly instead of JSON round-trip.
- **Omada provider.** Integer version comparison instead of string sort (fixes false negatives on values like `5.4.10`).
- **acl_check, probe isolation, port scan.** Critical correctness bugs including partial nmap error status and multi-gateway ACL probing.
- **MCP server.** Context cancellation respected in goroutines; initialization state tracked correctly.
- **embed-checksums.js.** Case-insensitive hex matching for GoReleaser `sha256sum` output on platforms that emit uppercase digests.
- **Codacy/Gosec/CodeQL.** Resolved CRITICAL/HIGH findings, correct suppression syntax per tool chain, and CodeQL config exclusions for intentional homelab TLS/SSH patterns.

### Documentation

- **Codacy guidance.** Resolved documentation findings; clarified personal spec exception path.

## [0.1.0] - 2026-06-02

Initial public release after major stabilization.

### Added
- Full CI pipeline (`.github/workflows/ci.yml`): `go vet → go test → go build` on every push/PR to main, using Go version from go.mod + caching.
- `.golangci.yml` + `make lint` target for consistent linting before push.
- Comprehensive unit test coverage improvements targeting previously untested packages (batfish, system helpers, report, CLI wiring, MCP dispatch, providers, etc.).
- Cross-platform test fixes (e.g., seendb unwritable path test).
- Professional npm distribution wrapper (`@nyx/cli`) fully aligned with current branding, GitHub org, and binary naming.
- Removal of legacy artifacts (`docs/spec.md`, stale npm references, empty directories).
- Review feedback addressed during stabilization PR (workflow permissions, golangci config version declaration).

### Changed
- `Makefile`: Improved `release` target documentation, added `lint` to phony targets, better Windows .exe handling in clean.
- Many packages received gofmt cleanup as part of enforcing higher standards.
- Provider registration and test isolation improvements.

### Fixed
- Several pre-existing test issues exposed by running real CI on Linux (most notably the seendb test).
- Module path inconsistency in Makefile.
- Legacy "netaudit" references throughout distribution artifacts.

### Notes
- This release focuses on making the project ready for external contributors and reliable distribution.
- Core engine, providers (omada + opnsense), snapshot/drift, MCP, and all 8 assertion types were already feature-complete before this release.
- No breaking changes. Version remains 0.1.0 as the first tagged public release.

[Unreleased]: https://github.com/jpvelasco/nyx/compare/v0.9.3...HEAD
[0.9.3]: https://github.com/jpvelasco/nyx/releases/tag/v0.9.3
[0.9.2]: https://github.com/jpvelasco/nyx/releases/tag/v0.9.2
[0.9.1]: https://github.com/jpvelasco/nyx/releases/tag/v0.9.1
[0.9.0]: https://github.com/jpvelasco/nyx/releases/tag/v0.9.0
[0.8.1]: https://github.com/jpvelasco/nyx/releases/tag/v0.8.1
[0.8.0]: https://github.com/jpvelasco/nyx/releases/tag/v0.8.0
[0.7.1]: https://github.com/jpvelasco/nyx/releases/tag/v0.7.1
[0.7.0]: https://github.com/jpvelasco/nyx/releases/tag/v0.7.0
[0.6.2]: https://github.com/jpvelasco/nyx/releases/tag/v0.6.2
[0.6.1]: https://github.com/jpvelasco/nyx/releases/tag/v0.6.1
[0.6.0]: https://github.com/jpvelasco/nyx/releases/tag/v0.6.0
[0.5.3]: https://github.com/jpvelasco/nyx/releases/tag/v0.5.3
[0.5.2]: https://github.com/jpvelasco/nyx/releases/tag/v0.5.2
[0.5.1]: https://github.com/jpvelasco/nyx/releases/tag/v0.5.1
[0.5.0]: https://github.com/jpvelasco/nyx/releases/tag/v0.5.0
[0.4.1]: https://github.com/jpvelasco/nyx/releases/tag/v0.4.1
[0.4.0]: https://github.com/jpvelasco/nyx/releases/tag/v0.4.0
[0.3.2]: https://github.com/jpvelasco/nyx/releases/tag/v0.3.2
[0.3.1]: https://github.com/jpvelasco/nyx/releases/tag/v0.3.1
[0.3.0]: https://github.com/jpvelasco/nyx/releases/tag/v0.3.0
[0.2.8]: https://github.com/jpvelasco/nyx/releases/tag/v0.2.8
[0.2.7]: https://github.com/jpvelasco/nyx/releases/tag/v0.2.7
[0.2.6]: https://github.com/jpvelasco/nyx/releases/tag/v0.2.6
[0.2.5]: https://github.com/jpvelasco/nyx/releases/tag/v0.2.5
[0.2.4]: https://github.com/jpvelasco/nyx/releases/tag/v0.2.4
[0.2.3]: https://github.com/jpvelasco/nyx/releases/tag/v0.2.3
[0.2.2]: https://github.com/jpvelasco/nyx/releases/tag/v0.2.2
[0.2.1]: https://github.com/jpvelasco/nyx/releases/tag/v0.2.1
[0.2.0]: https://github.com/jpvelasco/nyx/releases/tag/v0.2.0
[0.1.0]: https://github.com/jpvelasco/nyx/releases/tag/v0.1.0
