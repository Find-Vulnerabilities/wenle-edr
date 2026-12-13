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
  and Chrome sends observable page behaviour to a local native host. Hard rules
  cover obfuscated execution, hidden cross-origin frames, miner construction
  and executable drive-by downloads; a page-novelty model can convict an
  unseen benign feature combination on its own. The host and its AI profile are
  machine-wide (`C:\ProgramData\WenleAV\WebGuard`) with an administrator-only
  uninstall path. It does **not** classify phishing or login pages. A high-risk
  page is replaced by a red interstitial with the heading **This website may be
  dangerous**, a **More** button, and a **Continue at risk** button. Browsing is
  never hard-blocked and no page content leaves the machine.
- **Optional CPU emulator deep scan.** MWEmu can run suspicious or unknown PE
  files in the emulator for behavioural evidence. Manual scans have an
  off-by-default GUI switch; realtime monitoring uses the static+emulator union
  as a forced policy with no off switch.
- **AppContainer sandbox.** The deep-scan engine runs under an AppContainer
  token with no capabilities. It has no network by construction (verified
  `NET_FAIL` for a generic child), reads only the copied sample/engine/maps,
  writes only its output tree, and has no console window. The installer grants
  `ALL APPLICATION PACKAGES` read access to the engine and maps, never to the
  data directory or the user's Downloads folder.
- **Protected-process caller attestation.** Memory access to LSASS, Winlogon,
  CSRSS, SMSS, WinInit and Services is stripped by the driver. A caller may keep
  `PROCESS_VM_READ` only after the service verifies a trusted Microsoft
  signature, a `System32` path and a narrow image allowlist (WerFault,
  WerFaultSecure, Task Manager). PowerShell, cmd, rundll32, regsvr32 and
  SysWOW64 are refused even when Microsoft-signed.
- **Memory-injection telemetry.** The driver reports cross-process handle
  rights for RW-only, remote-write, `VM_OPERATION`/protect and
  `CREATE_THREAD`. The service chains a write/protect followed by a thread
  creation into `memory/remote-write-then-thread`; a new child process created
  by its parent and two operations inside 250 ms are suppressed as setup noise.
- **Registry autostart block.** PersistenceGuard restores autostart state, and
  the driver refuses Run/RunOnce/Winlogon/IFEO/Active Setup values that name an
  executable under Downloads, Temp or Users\Public before the value exists.
  Ordinary installers writing an installed program's path are still allowed.
- **Network monitoring and block.** The service reads the TCP table, attributes
  established connections to images, and for an unusual image/non-ordinary port
  adds a Windows Firewall outbound block for that program and terminates the
  live process. This is post-connect blocking on a 10-second poll, not an
  inline WFP callout.
- **Quarantine.** Detected files can be encrypted into the vault, restored,
  deleted, or kept on disk while access is denied. If an original cannot be
  deleted, the driver blocks it and the user is offered a restart.
- **PersistenceGuard.** Watches autostart locations (Run/RunOnce, Winlogon,
  scheduled tasks, services, IFEO, Active Setup and others) and restores
  changes while the service runs.
- **Self-protection.** The service and filter DACLs remove administrator STOP,
  DELETE and WRITE_DAC; the driver protects its images and strips process
  termination from ordinary callers; configuration writes are restricted to
  SYSTEM. `fltmc unload` and the service-registry `Start`/`ImagePath` values are
  refused unless the one-shot control authorization the Hello uninstall issues
  is present; a bare unload or `reg add Start=4` is denied. This is not a
  boundary against an offline administrator.
- **GUI, tray and CLI.** Notifications, quarantine management, scan control and
  a command-line interface for service and driver maintenance.
- **Rules are local.** A release may carry `rules.avdb`; if it does not, run
  `wenle rules update`. The product compiles and installs the result locally.

## Verification status (1.0.0)

The following were verified on a Windows 11 x64 VM before this revision:

```text
AppContainer engine: score 0.56, 19,999 instructions, no console
Generic AppContainer child: NET_FAIL (WSAEACCES 10013)
Service deep scan -> memdump -> quarantine: malicious, 2.3 MB
Realtime files examined: 3,520
Memory telemetry: RW-only 0x3, protect 0x4, thread 0x8
Chain: remote-write-then-thread and write-then-protect
Normal CreateProcess comparison: 0 new chain detections
Registry autostart block: Access denied; installed System32 path allowed
Network block: firewall=true, terminate=Terminated
Self-protection: service/filter stop/delete/config denied; driver file retained
```

Known limits, stated rather than hidden:

```text
- The driver in this release is test-signed; Secure Boot must be off.
- Network blocking is post-connect on a 10-second poll, not inline WFP.
- Registry blocking covers autostart values that point into scratch paths,
  not every registry write.
- Self-protection is not a boundary against an offline administrator.
```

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

The installer trusts `wenle-test-2026.cer`, enables test signing, reboots, and
resumes from an AtLogOn task. It installs the service and driver, fetches rules
if they are not in the payload, registers the GUI integrations, verifies every
signed PE/dll/sys with `Get-AuthenticodeSignature`, verifies the release
manifest, and starts the GUI.

The zip also carries a detached Ed25519 release signature (`manifest.sig` over
`manifest.txt` + `version.txt`) and `update-pubkey.hex`; `wenle update verify`
checks that signature before `update apply` is allowed to change anything.

## Install the browser behaviour guard (Edge/Chrome)

The browser guard has two pieces:

```text
native host  C:\ProgramData\WenleAV\WebGuard\wenle-webbridge.exe
extension    browser\wenle-webguard
```

The release zip must contain `browser\wenle-webguard`, `browser\install-wenle-webguard.ps1`
and `browser\uninstall-wenle-webguard.ps1`. If a release does not contain the
`browser\` directory, that release does not ship the browser guard.

### 1. Install the native host (administrator)

Open an elevated PowerShell in the extracted release folder:

```powershell
.\browser\install-wenle-webguard.ps1
```

This does not need the kernel driver, but it does need administrator rights:
it writes `C:\ProgramData\WenleAV\WebGuard` and registers the host under
`HKLM\Software\Google\Chrome\NativeMessagingHosts` and
`HKLM\Software\Microsoft\Edge\NativeMessagingHosts`.

The installer:

- copies `wenle-webbridge.exe` to `C:\ProgramData\WenleAV\WebGuard`;
- applies a machine-wide ACL (SYSTEM/Administrators FullControl, Users
  ReadAndExecute), so an ordinary user cannot replace the host;
- removes the old per-user `HKCU` registration so it cannot shadow the
  protected one;
- does not install or change any page-AI data file: the presence-novelty
  profile is compiled into the host.

If you build from source instead of using a release, build the host first:

```powershell
cargo build --release -p av-web --bin wenle-webbridge
.\browser\install-wenle-webguard.ps1
```

### 2. Load the extension in the browser

The extension is loaded as an unpacked developer extension because Chrome 137
and later branded builds ignore the `--load-extension` switch.

Chrome:

```text
chrome://extensions
â†’ Developer mode
â†’ Load unpacked
â†’ <release>\browser\wenle-webguard
```

Edge:

```text
edge://extensions
â†’ Developer mode
â†’ Load unpacked
â†’ <release>\browser\wenle-webguard
```

The extension has a fixed key, so its ID is always:

```text
dpfaidccopibmcjjjhcpjhddhjlhpjce
```

The native-host manifest is registered for exactly that origin.

### 3. Verify the guard

From the release folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\browser\test-web\serve.ps1
```

Open `http://127.0.0.1:8765/malicious.html`. The red page should show
**This website may be dangerous**; **More** reveals **Continue at risk**.
The fixture is harmless text, not malware.

The browser host now has two independent detectors:

```text
rules             known hard behaviour
page AI novelty   unseen benign feature combination
```

AI-only detention is allowed: a page with no hard rule can still produce
`WEB-PAGE-AI-NOVELTY` and the warning. A trusted Authenticode download may
downgrade an AI-only warning to `report`, but it never downgrades a hard rule
and never turns a malicious result into clean.

### 4. Remove the guard

Removing the extension is a browser operation and is never blocked by the
native host's file ACL:

```text
chrome://extensions â†’ Wenle Web Guard â†’ Remove
edge://extensions   â†’ Wenle Web Guard â†’ Remove
```

To also remove the machine-wide native host, use an elevated PowerShell:

```powershell
.\browser\uninstall-wenle-webguard.ps1
```

That removes the HKLM/HKCU native-messaging registrations, stops any running
`wenle-webbridge` processes, and deletes
`C:\ProgramData\WenleAV\WebGuard`. It does not touch `WenleAvService`, the
driver, quarantine, or rules.

Updating the page AI model requires rebuilding `wenle-webbridge.exe` because the
profile is embedded. Re-run the host installer afterwards and click **Reload**
on the extension.

Firefox is not supported by this extension.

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
STOP/DELETE and WRITE_DAC, and its registry key rejects `Start` writes. The
authorized removal path is part of the product and asks Windows Hello/TPM:

```powershell
# elevated PowerShell; Windows Hello prompt is expected
wenle uninstall

# or, from a release tree:
.\tools\uninstall-wenle.ps1
```

`wenle uninstall`:

1. asks Windows Hello/TPM and writes the one-shot STOP authorization,
2. stops the service through that authorization (an ordinary SCM stop has none
   and is refused),
3. signs a one-shot `uninstall.authorization` with the same Hello key; the
   hidden SYSTEM stage refuses to start without a valid signature, so
   `--apply-system` on its own is not a bypass,
4. runs the installed `wenle.exe` as SYSTEM, which authorizes one filter unload
   through the control IOCTL and removes the service, driver registration,
   shell/startup/notification integrations and `C:\WenleAV`.

SYSTEM retains full control of the service object for this path. Administrators
may send `SERVICE_STOP` (the Hello-authorized CLI needs it), but the service's
own handler refuses that control unless the signed one-shot authorization is
present; DELETE and WRITE_DAC remain absent for administrators. The system DACL
is the authorization boundary, not a hidden password.

`C:\ProgramData\WenleAV` is kept because it holds quarantine, logs and rules.
Pass `--purge-data` only after deciding what to do with quarantined files:

```powershell
wenle uninstall --purge-data
```

A loaded filter image can remain mapped until the next reboot. The uninstall
removes its registration and schedules the installation directory for deletion;
reboot if `fltmc filters` still lists `WenleAvFilter`.

### Recovery for builds before the Hello uninstall path

A build whose service DACL removed `WRITE_DAC` from both administrators **and**
SYSTEM cannot be opened through the service API at all. Its registry key is
still owned by Administrators, which is the recovery seam:

```powershell
# elevated PowerShell
.\tools\recover-uninstall-wenle.ps1 -WhatIf   # show the plan
.\tools\recover-uninstall-wenle.ps1 -Reboot   # disable keys, schedule cleanup, reboot
```

The script sets both service keys to `Start=4`, deletes the SCM keys, registers
a one-shot SYSTEM startup cleanup, and reboots. It is an emergency path for
already-broken installs, not the normal uninstall; current packages use
`wenle uninstall` and Windows Hello.

Some early builds also put an explicit deny ACE on the service key that blocks
SYSTEM. If the key survives the reboot, remove it offline:

```text
WinRE → Command Prompt
reg load HKLM\OFFLINE C:\Windows\System32\config\SYSTEM
reg delete HKLM\OFFLINE\ControlSet001\Services\WenleAvService /f
reg unload HKLM\OFFLINE
```

At that point the installation directory, driver image, filter and AMSI
provider are already gone; the service key is the only inert entry left.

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

- `Deep scan manual scans with the CPU emulator` â€” `scanning.deep_scan`,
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
