# TorProxy RS

A native Rust rewrite of TorProxy using egui, Tokio, and the Tor Expert Bundle.

**Status: 0.1.0 development milestone.** The main Tor path is implemented: the desktop UI can start and stop one to four independently supervised Tor workers, expose a loopback SOCKS5 gateway and HTTP/1.x forward proxy, and verify Tor egress before displaying the verified state. The original Python/PySide6 application remains the behavioral reference; this milestone does not claim feature parity.

## Project decisions

- **English-only UI.** The application, settings, logs, errors, and documentation are written in English. Persian localization and RTL support are out of scope.
- Native Rust application for Windows and Linux.
- egui/eframe desktop interface.
- Tor remains the managed routing engine; sing-box remains the planned optional TUN engine.
- Rust owns Tor process lifecycle, configuration, ControlPort authentication, proxy relays, runtime verification, and UI projection.
- Fail closed on Tor worker loss. There is no direct-network retry path in the SOCKS gateway or HTTP proxy.
- System proxy settings are not changed by this milestone.
- No Python or PySide6 dependency in the Rust application.

## Workspace

- **torproxy-core** — domain models, state contracts, and configuration validation.
- **torproxy-tor** — isolated Tor process ownership, SAFECOOKIE ControlPort authentication, lifecycle and multi-worker pool.
- **torproxy-proxy** — loopback SOCKS5 gateway and HTTP/1.x forward/CONNECT proxy.
- **torproxy-runtime** — single-owner Tokio actor, proxy supervision, cancellation, egress verification and metrics.
- **torproxy-ui** — egui application interface connected to the primary Tor runtime.
- **torproxy-desktop** — native executable and composition root.

## Main Tor runtime

Install a compatible Tor Expert Bundle and either add the Tor binary to `PATH` or set `TORPROXY_TOR_EXECUTABLE` to its full path. The application uses a separate per-user DataDirectory for each worker.

Default local endpoints:

| Endpoint | Address |
|---|---|
| SOCKS5 gateway | `127.0.0.1:9155` |
| HTTP forward proxy | `127.0.0.1:10818` |
| Tor worker SOCKS | `127.0.0.1:19155` onwards |
| Tor worker ControlPort | `127.0.0.1:54123` onwards |

The ControlPort is authenticated using SAFECOOKIE. The dashboard does not report Tor as verified based only on process startup or a successful SOCKS handshake. An independent request to the Tor Project check endpoint is sent through the managed local SOCKS gateway; a positive `IsTor` response is required for the verified state.

The UI supports one to four primary Tor workers, graceful Disconnect, NEWNYM fan-out, runtime logs and gateway traffic counters.

## Current limitations

- Tor Expert Bundle discovery/download, signature verification, and installation are not yet integrated; a Tor executable must already be installed.
- System proxy snapshot/apply/restore is not implemented. The application does not modify Windows or GNOME proxy settings.
- sing-box TUN, bridges and pluggable transports, custom Tor profiles, Developer Tor, Onion Services, routing rules, browser profiles, tray integration, updater, and persistent settings are not implemented yet.
- Egress verification currently samples the managed gateway; independent per-worker exit verification and ongoing health-based worker quarantine are pending.
- This milestone is a functional core slice, not a replacement for every feature of the original TorProxy.

## Build and validation

Rust 1.95 or newer is required by the selected eframe 0.38.1 release.

```sh
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --all-targets
cargo run -p torproxy-desktop
```

On Linux, install the native development packages required by eframe/winit first. See the [eframe documentation](https://docs.rs/eframe/0.38.1/eframe/).

## Migration reference

The upstream behavior reference is [nima-salamat/tor-proxy](https://github.com/nima-salamat/tor-proxy). See:

- [Architecture and safety boundaries](docs/ARCHITECTURE.md)
- [Feature-by-feature migration plan](docs/MIGRATION_PLAN.md)

## License

MIT. See [LICENSE](LICENSE).
