# TorProxy RS 0.1.0 — Early Preview

TorProxy RS is the native Rust/egui rewrite of TorProxy. This is the first functional-core preview, not a feature-complete replacement for the original application.

## Included in this preview

- Native Windows x86_64 and Linux x86_64 desktop builds.
- Start and gracefully stop one to four independently supervised Tor workers.
- Per-worker data directories and loopback-only SOCKS and ControlPort endpoints.
- SAFECOOKIE ControlPort authentication.
- Stable loopback SOCKS5 gateway with bounded connections and worker failover.
- Loopback HTTP forward proxy, including CONNECT tunneling.
- Tor egress verification through the managed gateway before the UI reports a verified connection.
- NEWNYM fan-out, runtime status, logs, and gateway traffic counters.
- Fail-closed proxy behavior: there is no direct-network fallback when Tor workers are unavailable.

## Requirements

A compatible Tor Expert Bundle must be installed separately. Make tor / tor.exe available on PATH, or set TORPROXY_TOR_EXECUTABLE to the executable's full path.

On Linux, use a desktop environment with the X11/Wayland and graphics runtime libraries required by eframe/winit. The archive contains the application binary and documentation; it does not bundle the Tor runtime.

## Not included yet

This preview does not provide full feature parity with the Python/PySide6 TorProxy application. In particular:

- System proxy snapshot/apply/restore is not implemented. TorProxy RS does not change Windows or GNOME proxy settings.
- sing-box system TUN is not implemented.
- Tor Expert Bundle download, installation, and signature verification are not integrated.
- Bridges and pluggable transports, Custom Tor, Developer Tor, Onion Services, routing rules, browser profiles, tray integration, updater, and persistent settings remain incomplete.
- Per-worker exit verification and continuous health-based worker quarantine remain pending.

## Safety notes

- All proxy listeners are restricted to loopback.
- The SOCKS gateway has no direct-network fallback.
- The application only manages Tor processes it starts itself.
- A successful build and CI run do not replace testing on the target desktop with a real Tor Expert Bundle.

## Validation

The source commit used for this preview passed the repository CI on Windows and Linux, including formatting, workspace tests, Clippy with warnings denied, and workspace checks.


## Package files

- TorProxy-RS-v0.1.0-windows-x86_64.zip
- TorProxy-RS-v0.1.0-linux-x86_64.tar.gz
- SHA256SUMS.txt
