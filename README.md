# TorProxy RS

A native Rust rewrite of TorProxy, using egui for the desktop interface.

**Status: UI foundation.** The native desktop shell now has a navigable dashboard, feature-page layouts, a dark/light visual palette, and explicit runtime-readiness states. It is not a feature-complete replacement yet. The original Python/PySide6 application remains the behavioral reference and must stay usable until each replacement subsystem has passed its acceptance tests.

## Project decisions

- **English-only UI.** The application, settings, logs, errors, and documentation are written in English. Persian localization and RTL support are explicitly out of scope.
- Native Rust application for Windows and Linux.
- egui/eframe desktop interface.
- Preserve the existing TorProxy feature set and configuration data.
- Keep Tor and sing-box as independently maintained engines; Rust owns their lifecycle, configuration, verification, and integration.
- Fail closed on uncertain process ownership, proxy restoration, and tunnel cleanup.
- No Python or PySide6 dependency in the final application.

## Workspace

- **torproxy-core** — domain models, state contracts, and configuration validation.
- **torproxy-ui** — egui presentation shell.
- **torproxy-desktop** — native executable and application composition root.

## Current implementation boundary

The current UI is a shell only. It does not start Tor, create a proxy, modify operating-system proxy settings, install a tunnel, or publish Onion Services. Those controls remain disabled until their Rust runtime implementations and safety tests are complete. No fake connection state is presented as a real Tor connection.

## Build

Rust 1.95 or newer is required by the selected eframe 0.38.1 release.

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo run -p torproxy-desktop
```

On Linux, install the native development packages required by eframe/winit first. See the [eframe documentation](https://docs.rs/eframe/0.38.1/eframe/).

## Migration reference

The upstream behavior reference is [nima-salamat/tor-proxy](https://github.com/nima-salamat/tor-proxy). See:

- [Architecture and safety boundaries](docs/ARCHITECTURE.md)
- [Feature-by-feature migration plan](docs/MIGRATION_PLAN.md)

## License

MIT. See [LICENSE](LICENSE).
