# TorProxy RS

A native Rust rewrite of TorProxy using egui, Tokio, and the Tor Expert Bundle.

**Status: 0.2.0 development milestone.** The native desktop app can start and stop one to four independently supervised Tor workers, expose a loopback SOCKS5 gateway and HTTP/1.x forward proxy, verify Tor egress, share supported settings with the original Python application's `config.json`, and manage custom and built-in Tor bridges. This milestone adds real bridge storage, editing, validation, and Tor launch integration. It is not yet a full feature-parity replacement for Python TorProxy.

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

- **torproxy-core** — domain models, state contracts, Python-compatible user paths and lossless `config.json` storage, and bridge record parsing.
- **torproxy-tor** — isolated Tor process ownership, SAFECOOKIE ControlPort authentication, custom pluggable transports, and verified built-in bridge resolution.
- **torproxy-proxy** — loopback SOCKS5 gateway and HTTP/1.x forward/CONNECT proxy.
- **torproxy-runtime** — single-owner Tokio actor, proxy supervision, cancellation, egress verification and metrics.
- **torproxy-ui** — egui application interface, shared settings, and custom/built-in bridge manager connected to the primary Tor runtime.
- **torproxy-desktop** — native executable and composition root.

## Main Tor runtime

Install a compatible Tor Expert Bundle and either add the Tor binary to `PATH`, set `TORPROXY_TOR_EXECUTABLE`, or save its path in the shared Python configuration. The app also searches the existing per-user TorProxy `bundles` directory for a managed installation. Each worker uses a separate Tor `DataDirectory`.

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

The Rust app reuses the same per-user configuration and writable data roots as the Python edition:

| Platform | Settings file | Tor data root |
|---|---|---|
| Windows | `%APPDATA%\\TorProxy\\config.json` | `%LOCALAPPDATA%\\TorProxy` |
| Linux | `$XDG_CONFIG_HOME/torproxy/config.json` (default: `~/.config/torproxy/config.json`) | `$XDG_DATA_HOME/torproxy` (default: `~/.local/share/torproxy`) |
| macOS | `~/Library/Application Support/TorProxy/Config/config.json` | `~/Library/Application Support/TorProxy` |

The first Tor worker uses the same `tor` data directory as Python; additional workers use `tor-workers/instance-N`. The app reads and writes the shared `tor_path`, `bridge`, `bridge_mode`, `builtin_bridge`, `bridge_transport`, `bridges`, `bridge_profiles`, `webtunnel_sni_imitation`, and `webtunnel_use_default_tls` settings. Writes are atomic, and Python-only settings that Rust does not understand are retained rather than deleted. Supported bridge keys are normalized using the same record grammar as the Python bridge editor. Invalid legacy records are preserved for repair rather than silently discarded.

## Bridge management

The Bridges page provides:

- **Direct**, **Custom**, **Built-in Snowflake**, and **Built-in Meek** connection modes.
- Separate manual profiles for standard, obfs4, Snowflake, WebTunnel, meek_lite, and mixed records.
- Multi-line paste, record splitting, IPv4/IPv6 validation, fingerprint and option validation, de-duplication, edit, and remove.
- Persistent edits in the shared Python `config.json`. The selected profile's active list is mirrored to `bridges`, matching the Python configuration model.
- WebTunnel compatibility controls for `utls=none` and SNI imitation.

Custom pluggable transports use the selected Tor installation's `pluggable_transports/lyrebird` executable (`lyrebird.exe` on Windows). The generated `torrc` contains `UseBridges`, `ClientTransportPlugin`, and `Bridge` directives. WebTunnel also receives the Python-compatible Go TLS compatibility environment setting. Missing transport executables cause startup to fail closed; the selected bridge type is never silently ignored. Changes are persisted immediately and take effect on the next Tor start; already-running Tor processes are not mutated in place.

### Built-in Snowflake and Meek

Built-in presets are loaded from the managed Tor Expert Bundle's `tor/pluggable_transports/pt_config.json`, with transport declarations falling back to `data/torrc-defaults`. The resolver checks the Python-generated `.torproxy-verified.json` provenance marker and the recorded SHA-256 of the bundle archive, selects the Python-compatible Snowflake/Meek aliases, validates the exact transport declaration, and compares the installed Lyrebird binary with the corresponding bytes in the verified archive. The exact protocol list and arguments declared by the bundle are passed to Tor.

Built-in presets require a TorProxy-managed x86_64 Expert Bundle with its marker and original archive present. A `local_unverified` import may be used for ordinary Tor after the user has accepted it, but it is not accepted as a source of built-in presets. For an OpenPGP-marked bundle, the Rust app checks the marker and signature sidecar's presence and the archive digest; it does not independently execute GPG or perform bundle acquisition.

## Current limitations

- Native Tor Expert Bundle discovery, download, installation, and OpenPGP verification are not implemented. Install/verify a bundle using the Python application or another trusted process first; Rust consumes the resulting shared files and verification marker.
- System proxy snapshot/apply/restore is not implemented. The application does not modify Windows or GNOME proxy settings.
- Bridge health probing, automatic bridge pruning/distribution, sing-box TUN, custom Tor profiles, Developer Tor, Onion Services, routing rules, browser profiles, tray integration, and updater are not implemented yet.
- Python-only settings are retained in the shared JSON file but are not all exposed in the Rust UI.
- Egress verification currently samples the managed gateway; independent per-worker exit verification and ongoing health-based worker quarantine are pending.
- CI tests exercise parser/config migration, bundle fixture validation, transport declaration generation, and runtime plumbing. They do not replace testing against a real Tor bundle and live bridges on a desktop network.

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
