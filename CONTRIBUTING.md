# Contributing

## Requirements

- Rust 1.95 or newer
- Cargo
- On Linux, the native development packages required by eframe/winit

## Local checks

```sh
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --all-targets
```

## Engineering rules

- Keep the UI English-only.
- Do not claim a Tor connection is ready without runtime evidence.
- Never add a direct-network fallback to a failed Tor-routed operation.
- Keep process ownership and privileged operations inside dedicated runtime/platform crates.
- Use bounded tasks, explicit timeouts, cancellation, and deterministic shutdown.
- Add tests for both successful behavior and failure/recovery paths.
- Do not remove a migration checklist item until its acceptance tests pass.
