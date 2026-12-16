# TorProxy RS 0.2.0 — Bridge Management Preview

TorProxy RS 0.2.0 extends the native Rust desktop app with Python-compatible bridge storage and execution. This remains a prerelease development milestone; it is not a feature-complete replacement for the Python/PySide6 application.

## Bridge management

- Direct, Custom, Built-in Snowflake, and Built-in Meek modes.
- Per-transport saved lists for standard, obfs4, Snowflake, WebTunnel, meek_lite, and mixed records.
- Multi-line paste, bridge record splitting, IPv4/IPv6 endpoint validation, fingerprint/option validation, de-duplication, edit, and remove.
- Changes are saved to the original Python TorProxy per-user `config.json`; existing Python-only keys are preserved.
- The active list is mirrored between `bridges` and the selected `bridge_profiles` entry using the Python configuration model.
- WebTunnel SNI imitation, `utls=none`, and the Python-compatible Go TLS compatibility environment are applied to Tor startup.
- Custom transports use Lyrebird from the selected Tor installation. Missing transport executables fail closed.

## Built-in Snowflake and Meek

- Reads bridge presets and transport declarations from the managed Expert Bundle archive (`pt_config.json`, with `torrc-defaults` fallback).
- Uses the Python-generated `.torproxy-verified.json` marker and checks the recorded SHA-256 archive digest.
- Validates the selected preset and the exact `ClientTransportPlugin` declaration, then checks the installed Lyrebird executable against the matching archive member.
- Local-unverified bundles can be used for ordinary Tor after the user's trust decision, but are not accepted as a source of built-in presets.

The Rust app does not download, install, or independently OpenPGP-verify Tor bundles. Install and verify a compatible Tor Expert Bundle using the Python application or another trusted process. The Rust app consumes the existing per-user files and marker.

## Shared Python data

- Reuses the original Windows, Linux/XDG, and macOS configuration/data roots.
- Loads the saved `tor_path`, built-in preset selection, manual bridge profiles, active bridge list, and WebTunnel settings.
- Atomically saves recognized fields while preserving fields that are not yet exposed in the Rust UI.
- Keeps the primary Tor `DataDirectory` at the Python-compatible `tor` path and isolates additional workers.

## Validation

The source commit passed repository CI on Windows and Linux:
- `cargo fmt --all -- --check`
- `cargo test --workspace --all-targets`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo check --workspace --all-targets`

Tests cover bridge parsing and profile migration, built-in preset fixtures, archive tampering/provenance handling, exact transport command generation, and WebTunnel configuration. This automated validation does not replace a real desktop test with an installed Tor Expert Bundle and live bridges.

## Still outside this release

System proxy management, sing-box TUN, custom Tor profiles, Developer Tor, Onion Services, bridge health probing/automatic pruning/distribution, routing rules, browser profiles, tray integration, updater, and automatic Tor Expert Bundle acquisition remain unimplemented.
