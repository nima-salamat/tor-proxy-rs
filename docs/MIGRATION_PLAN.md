# Feature-by-feature migration plan

This checklist is based on the current upstream repository and its architecture, Tor services, Onion Hosting, configuration, and security guides.

A feature is complete only when behavior, failure handling, persistence, and automated tests have been ported. A matching button or page alone does not count.

## Foundation

- [x] Rust workspace and crate boundaries
- [x] Domain status/configuration contracts
- [x] Native egui executable shell
- [x] English-only interface decision
- [ ] Persistent configuration store and schema migration
- [x] Typed primary Tor commands, state snapshots and lifecycle actor (UI wiring remains pending)
- [ ] Automated UI screenshot/layout tests

## Main Tor connection

- [ ] Tor bundle discovery and executable selection
- [x] Isolated torrc generation with loopback-only SOCKS/ControlPort and optional DNSPort
- [x] Owned child-process spawning, exclusive DataDirectory locking, and bounded stdout/stderr draining
- [x] SAFECOOKIE ControlPort authentication with server-hash verification
- [x] ControlPort/bootstrap startup deadlines and graceful shutdown with bounded forced termination
- [x] Bootstrap progress polling and SOCKS protocol-level readiness verification
- [x] Cancellation-safe primary Tor startup and disconnect actor
- [ ] Full process identity reconciliation and external process ownership checks
- [ ] ControlPort event subscriptions and privacy-safe event aggregation
- [x] READY is withheld until the Tor Project check returns IsTor=true through the managed SOCKS gateway
- [ ] Multi-target SOCKS health checks
- [x] Primary worker pool (1-4 instances) with transactional startup and rollback
- [ ] Worker quality metrics, balancing and failover
- [x] NEWNYM fan-out across owned primary workers
- [ ] Reconciliation of stale/orphaned processes

## Local proxy and routing

- [x] Stable loopback SOCKS5 gateway with bounded sessions, managed-worker failover, traffic counters and fail-closed behavior
- [ ] SOCKS5 authentication for opted-in LAN clients
- [x] HTTP/1.x absolute-form parsing, Host normalization and hop-by-hop header filtering
- [x] HTTPS CONNECT tunnel and raw TCP relay through the local SOCKS5 gateway
- [x] Bounded client concurrency and bounded shutdown/drain behavior
- [ ] Shared blocked-host/direct-exclusion policy
- [ ] IDNA and hostname wildcard semantics
- [ ] Remote DNS through SOCKS5H
- [x] Explicit route behavior with no silent direct fallback
- [ ] Traffic accounting and SQLite history
- [ ] IP verification through the configured proxy path

## Bridges and isolated Tor services

- [ ] Bridge parser and normalization
- [ ] obfs4, Snowflake, WebTunnel and meek_lite profiles
- [ ] Built-in bridge retrieval and QR import
- [ ] Bridge preflight and safe pruning
- [ ] Deterministic bridge distribution across primary workers
- [ ] Custom Tor profile CRUD and lifecycle
- [ ] Per-profile ports, data directories, logs and network policy
- [ ] Developer Tor independent runtime
- [ ] v3 Onion Service creation and deletion
- [ ] Multi-port loopback-only mappings
- [ ] Persistent/ephemeral service lifetime
- [ ] Private client authorization and secret storage
- [ ] Onion traffic diagnostics

## Platform and optional system tunnel

- [ ] Windows system proxy snapshot/apply/restore semantics
- [ ] GNOME proxy adapter
- [ ] Tray behavior and single-instance handling
- [ ] Global hotkeys with platform-specific backends
- [ ] Browser discovery, isolated profiles and safe launch arguments
- [ ] sing-box release pinning and SHA-256 verification
- [ ] Safe archive extraction and installation manifests
- [ ] Privileged helper protocol and path validation
- [ ] Windows TUN lifecycle and orphan reconciliation
- [ ] Linux TUN lifecycle and orphan reconciliation
- [ ] TCP-only routing, DNS FakeIP/reverse mapping and UDP rejection
- [ ] Tunnel traffic test and diagnostics

## Bundles, settings and release

- [ ] Tor release discovery and bundle inventory
- [ ] Optional OpenPGP verification and pinned key handling
- [ ] Bundle import trust labels
- [ ] Per-user paths and restrictive secret permissions
- [ ] Atomic settings migration from the Python app
- [ ] Application updater
- [ ] Windows and Linux release packaging
- [ ] Full regression suite against the existing TorProxy behavior
