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
- **Browser behaviour protection (preview).** A Manifest V3 extension for Edge
  and Chrome sends observable page behaviour to a local native host. Rules and
  the existing script AI decide whether the page shows behaviour such as
  obfuscated execution, hidden cross-origin frames, miner construction or an
  executable drive-by download. It does **not** classify phishing or login
  pages. A high-risk page is replaced by a red interstitial with the heading
  **This website may be dangerous**, a **More** button, and a **Continue at
  risk** button. Browsing is never hard-blocked and no page content leaves the
  machine.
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

## Install the browser behaviour guard (Edge/Chrome)

This is a per-user install; it does not need administrator rights and does not
touch the driver.

1. Build the native host from this checkout:

   ```powershell
   cargo build --release -p av-web --bin wenle-webbridge
   ```

2. Install the native host and register it for both browsers:

   ```powershell
   .\browser\install-wenle-webguard.ps1
   ```

   By default the bridge is copied to
   `%LOCALAPPDATA%\WenleAV\WebGuard\wenle-webbridge.exe` and the native messaging
   manifest is registered under the current user's Chrome and Edge keys.

3. Load the extension:

   - Chrome: open `chrome://extensions`, enable **Developer mode**, click
     **Load unpacked**, and select `browser\wenle-webguard`.
   - Edge: open `edge://extensions`, enable **Developer mode**, click
     **Load unpacked**, and select `browser\wenle-webguard`.

   The extension has a fixed key, so its ID is
   `dpfaidccopibmcjjjhcpjhddhjlhpjce`; the native-host manifest is generated
   with that exact origin.

4. Test the warning with the harmless fixture:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\browser\test-web\serve.ps1
   ```

   Open `http://127.0.0.1:8765/malicious.html`. The red page should say
   **This website may be dangerous**; **More** reveals **Continue at risk**.
   The fixture only contains harmless strings, no malware.

Chrome 137 and later branded builds ignore the `--load-extension` command line
switch. Use **Load unpacked** during development, or deploy through the Chrome
Web Store, Edge Add-ons, or an enterprise `ExtensionInstallForcelist` policy for
production. Firefox is not supported by this extension.

The warning requires at least one hard behavioural signal (crypto mining,
executable download, miner construction, or hidden frame plus raw-IP traffic).
The script model is supporting evidence only; this is what keeps large
first-party JavaScript on normal sites from producing warnings.

## Update an existing installation

```powershell
.\wenle.exe update verify <extracted-folder>
.\wenle.exe update apply <extracted-folder>
```

A loaded driver cannot be replaced in place. If a release includes a new
`WenleAvFilter.sys`, unload it at boot before installing the new image, as the
release notes describe.

## Uninstall

The service is deliberately protected: its service DACL rejects administrator
STOP/DELETE, and its registry key rejects `Start` writes. Use the product's
Windows Hello/TPM authorization for the stop, then let a SYSTEM task remove the
service (the service DACL intentionally refuses administrator DELETE):

```powershell
# elevated PowerShell; Windows Hello prompt is expected
.\tools\uninstall-wenle.ps1
```

The script:

1. calls `wenle auth stop` (Windows Hello/TPM),
2. runs `wenle service remove` from a temporary SYSTEM scheduled task,
3. removes the watchdog, shell/startup/notification integrations and driver,
4. deletes `C:\WenleAV`.

`C:\ProgramData\WenleAV` is kept because it holds quarantine, logs and rules.
Remove it separately only after deciding what to do with quarantined files.

The registry hardening is applied by `install-wenle.ps1` and can be checked with
`tools\harden-service-acl.ps1 -TestOnly`. It is not an absolute boundary against
an offline administrator: the key owner is still Administrators, so ownership
takeover remains possible. It closes the ordinary regedit `Start=4` path.

## Optional deep scan

The package includes `wenle-mwemu.exe`. The worker is looked up, in order, at:

```text
WENLE_MWEMU_WORKER
C:\WenleAV\wenle-mwemu.exe
wenle-mwemu.exe (beside the calling binary)
```

If the worker or its engine is missing, static detection still works and deep
scan is simply unavailable.

There is **one user switch**, not two:

- `Deep scan manual scans with the CPU emulator` — `scanning.deep_scan`,
  off by default. It applies only to scans started from the GUI.

Realtime file monitoring does **not** have an off switch. The loader forces
`scanning.monitor_deep_scan = true` even when an older `config.toml` says
`false`; every PE seen by the realtime watcher is scanned statically and under
MWEmu, and the two verdicts are combined. This is a product policy, not a user
preference. Because the user switch is only for manual scans, changing it does
not require a service restart.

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
