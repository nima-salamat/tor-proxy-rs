# TorProxy RS

A native Rust rewrite of TorProxy using egui, Tokio, and the Tor Expert Bundle.

**Status: post-0.1.0 development.** The native desktop app can start and stop one to four independently supervised Tor workers, expose a loopback SOCKS5 gateway and HTTP/1.x forward proxy, verify Tor egress, persist the supported settings in the original Python application's config.json, and manage custom Tor bridges. The original Python/PySide6 application remains the behavioral reference; the Rust rewrite still does not claim full feature parity.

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

- **torproxy-core** — domain models, state contracts, Python-compatible user paths and lossless config.json storage, and bridge record parsing.
- **torproxy-tor** — isolated Tor process ownership, SAFECOOKIE ControlPort authentication, lifecycle and multi-worker pool.
- **torproxy-proxy** — loopback SOCKS5 gateway and HTTP/1.x forward/CONNECT proxy.
- **torproxy-runtime** — single-owner Tokio actor, proxy supervision, cancellation, egress verification and metrics.
- **torproxy-ui** — egui application interface, shared settings, and custom bridge manager connected to the primary Tor runtime.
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

## Python data compatibility

The Rust app reuses the same per-user paths as the Python edition:

| Platform | Settings | Tor data |
|---|---|---|
| Windows | %APPDATA%\\TorProxy\\config.json | %LOCALAPPDATA%\\TorProxy\\tor |
| Linux | $XDG_CONFIG_HOME/torproxy/config.json (default: ~/.config/torproxy/config.json) | $XDG_DATA_HOME/torproxy/tor (default: ~/.local/share/torproxy/tor) |
| macOS | ~/Library/Application Support/TorProxy/Config/config.json | ~/Library/Application Support/TorProxy/tor |

The first Tor worker uses the same data directory as Python (tor); additional workers use tor-workers/instance-N. Configuration saves update the keys known to the Rust app while retaining unrelated Python settings. Bridge settings use the existing bridge_mode, bridge_transport, bridges, bridge_profiles, webtunnel_sni_imitation, and webtunnel_use_default_tls keys.

## Custom bridges

The Bridges page supports Direct and Custom modes, per-transport profiles (standard, obfs4, Snowflake, WebTunnel, meek_lite, and mixed), multiline paste, validation, deduplication, editing, and removal. Validated custom records are saved to the shared config.json and passed into every managed Tor worker at the next connection.

For pluggable transports, the selected Tor installation must include pluggable_transports/lyrebird (lyrebird.exe on Windows). The generated torrc contains UseBridges, ClientTransportPlugin, and Bridge directives. WebTunnel uses the same optional utls=none compatibility setting and SNI imitation option as the Python app. If Lyrebird is missing, startup fails closed rather than ignoring the selected bridge type. Python-managed built-in bridge presets are preserved in config.json but are not yet launched by the Rust runtime.

## Current limitations

- Tor Expert Bundle discovery/download, signature verification, and installation are not yet integrated; a Tor executable must already be installed.
- System proxy snapshot/apply/restore is not implemented. The application does not modify Windows or GNOME proxy settings.
- Built-in bridge bundle verification/preset launching, bridge health and bridge distribution, sing-box TUN, system proxy snapshot/apply/restore, custom Tor profiles, Developer Tor, Onion Services, routing rules, browser profiles, tray integration, and updater are not implemented yet.
- Shared persistence currently covers the Rust-supported settings and bridge fields only. Other Python-only keys are retained but are not yet exposed in the Rust UI.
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
