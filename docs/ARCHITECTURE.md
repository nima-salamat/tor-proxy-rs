# Architecture baseline

## Repository boundary

This repository is the native Rust rewrite. The current Python/PySide6 repository remains the source of truth for observable behavior until a feature has been ported, tested, and accepted here.

The target is not a new Tor implementation. Tor remains the managed routing engine, and sing-box remains the optional TUN engine. Rust is responsible for process ownership, configuration generation, protocol control, data flow, lifecycle safety, persistence, platform integration, and the UI.

## Workspace crates

| Crate | Responsibility | Status |
|---|---|---|
| torproxy-core | Domain models, state contracts, configuration validation | Initial |
| torproxy-tor | Isolated Tor process ownership, SAFECOOKIE ControlPort, bootstrap and bounded logs | First runtime slice |
| torproxy-ui | egui presentation shell | Initial |
| torproxy-desktop | Native executable and composition root | Initial |
| torproxy-runtime (planned) | Application actor, commands, cancellation and service graph | Planned |
| torproxy-tor (planned) | Tor process ownership, torrc generation and ControlPort | Planned |
| torproxy-proxy (planned) | SOCKS gateway, HTTP proxy and host policy | Planned |
| torproxy-services (planned) | Custom profiles, Developer Tor and Onion Services | Planned |
| torproxy-tunnel (planned) | sing-box lifecycle and privileged helper | Planned |
| torproxy-platform (planned) | Windows/Linux system proxy, process and desktop adapters | Planned |
| torproxy-bundles (planned) | Release discovery, downloads, verification and extraction | Planned |
| torproxy-storage (planned) | Atomic config, SQLite history, credentials and migration | Planned |

## Non-negotiable safety invariants

1. A PID is not proof of process ownership. Record and validate PID, creation time, executable identity, configuration path, and the per-instance data-directory lock before adopting or terminating a process.
2. READY must be evidence-based: Tor bootstrap complete, authenticated ControlPort bound to the owned PID, SOCKS listener usable, and network reachability separately classified as Tor-verified or reachable-but-unverified.
3. No failed Tor-routed request may silently retry through the direct network.
4. Exclusions are explicit direct routes and must remain visually distinguishable from Tor-routed traffic.
5. The local HTTP, SOCKS, ControlPort, and DNS listeners bind to loopback by default. LAN exposure requires explicit opt-in and appropriate authentication.
6. System proxy restoration is conditional: restore only when the live values still match the exact values TorProxy applied.
7. Do not stop Tor while a dependent proxy handler or TUN route may still need it.
8. Do not kill or adopt unknown processes, and do not remove an interface whose identity cannot be verified.
9. Privileged helpers receive a narrow, validated request and revalidate paths, executable identity, configuration, and archive hashes at the privilege boundary.
10. No Onion private key or upstream credential is written to the general application configuration.
11. UI state is a projection of runtime events; it is never the source of truth for process or route ownership.
12. The interface must distinguish unavailable, unverified, failed, and verified states. It must not simulate success.

## Concurrency model

Use Tokio for asynchronous I/O and bounded channels for command/event delivery. A single owner/actor should control each Tor process lifecycle. Independent workers may probe connectivity or collect events, but must not race start/stop operations. Cancellation must propagate into socket handlers and subprocess waits.

Do not create unbounded task-per-connection work. Every listener and worker pool needs explicit capacity, deadlines, cancellation, and shutdown behavior.

## UI boundary

The egui UI sends typed commands and consumes immutable snapshots/events. It must not call blocking process, file, network, or privileged operations from the rendering callback. Page construction and drawing must remain cheap.

The UI and all user-facing output are English-only. Persian localization and right-to-left layout are out of scope.
