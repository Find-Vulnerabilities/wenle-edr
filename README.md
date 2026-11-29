# Wenle EDR 1.0.0

A Windows endpoint protection agent written in Rust. It combines a kernel
minifilter, realtime file monitoring, static and AI detection, quarantine, and
an optional CPU-emulator deep scan. No cloud, no telemetry, no feed.

## Features

- **Realtime protection.** A minifilter and a filesystem watcher scan files as
  they are written or opened. Large archives are moved to a background scanner
  instead of blocking the watcher; the file stays blocked until the verdict is
  clean.
- **AI detection.** PE, script and process-behaviour models run beside YARA
  signatures and structural heuristics. A verdict names the evidence behind it.
- **Optional CPU emulator deep scan.** MWEmu can run suspicious or unknown PE
  files in the emulator for behavioural evidence. It is off by default and has
  two independent GUI switches: one for manual scans, one for file monitoring.
- **Quarantine.** Detected files can be encrypted into the vault, restored,
  deleted, or kept on disk while access is denied. If an original cannot be
  deleted, the driver blocks it and the user is offered a restart.
- **PersistenceGuard.** Watches autostart locations (Run/RunOnce, Winlogon,
  scheduled tasks, services, IFEO, Active Setup and others) and restores
  changes while the service runs.
- **GUI, tray and CLI.** Notifications, quarantine management, scan control and
  a command-line interface for service and driver maintenance.
- **Rules are not bundled.** Fetch them with `wenle rules update`; the product
  compiles and installs the result locally.

## Install (new machine)

Requirements: Windows 11 x64, administrator, test signing enabled, Secure Boot
off. The driver in this release is test-signed; do not deploy it as a
production-signed product.

1. Download `wenle-1.0.0.zip`.
2. Extract it and open an elevated PowerShell in that folder.
3. Check the payload first:

   ```powershell
   .\install-wenle.ps1 -DryRun
   ```

4. Install:

   ```powershell
   .\install-wenle.ps1
   ```

The installer enables test signing, reboots, and resumes from an AtLogOn task.
It installs the service and driver, fetches rules if they are not in the
payload, registers the GUI integrations, verifies the files, and starts the
GUI.

## Update an existing installation

```powershell
.\wenle.exe update verify <extracted-folder>
.\wenle.exe update apply <extracted-folder>
```

A loaded driver cannot be replaced in place. If a release includes a new
`WenleAvFilter.sys`, unload it at boot before installing the new image, as the
release notes describe.

## Optional deep scan

The package includes `wenle-mwemu.exe`. The MWEmu engine is separate and is
looked up at:

```
C:\ProgramData\WenleAV\sandbox\mwemu\bin\mwemu.exe
```

If the engine is not present, static detection still works and deep scan is
simply unavailable. Enable it in **Settings > Scanning**:

- `Deep scan manual scans with the CPU emulator`
- `Deep scan file monitoring with the CPU emulator`

Both are off by default. The realtime switch takes effect after the service
restarts.

## Verify

```powershell
C:\WenleAV\wenle.exe --version
fltmc filters
C:\WenleAV\wenle.exe protect verify
```

`fltmc` should list `WenleAvFilter`.

## Limits

- The driver is test-signed and requires test signing; Secure Boot and HVCI may
  refuse it.
- Administrator or kernel-level malware can still bypass user-mode parts of the
  product.
- Deep scan is slower than static analysis and is intended for suspicious or
  unknown PE files, not every file.
- The optional MWEmu engine and its maps are not part of the zip.

## License

MIT. Rules fetched by `wenle rules update` keep their upstream licenses.
