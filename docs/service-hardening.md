# Service hardening: DACL and signed updates

## P0: service DACL

`install-wenle.ps1` now applies:

```text
SY  0x000F01FF
BA  0x0002009D
IU  0x00020084
```

BA/IU keep query/start/interrogate/read; they lose:

```text
SERVICE_STOP
SERVICE_CHANGE_CONFIG
DELETE
WRITE_DAC
WRITE_OWNER
```

The SDDL was validated with Windows
`ConvertStringSecurityDescriptorToSecurityDescriptor` (`valid=True`, 92-byte
descriptor). It has **not** been applied to a running installation by this
change; the installer applies it on the next elevated install.

Limits: the service object owner is unchanged, and an administrator with
restore/ownership rights or SYSTEM/offline access can still replace the ACL or
the binaries. This is tamper deterrence, not a security boundary against
Administrator.

## P3: user-mode watchdog and tamper response

The service already has the process/directory DACL repair and manifest hash
checks (`av-service::tamper`, `selfprotect`). This change adds the missing
availability piece:

```text
WenleAvWatchdog scheduled task
  runs as SYSTEM
  at startup and every minute
  executes: wenle.exe service ensure
```

`service ensure`:

```text
running        -> no-op
stopped        -> start the service
stop pending   -> wait for the next pass
update.lock    -> skip, so watchdog does not race stop/replace/start
```

`update apply` acquires `update.lock` before it stops the service and removes it
on every exit path. A lock older than 30 minutes is treated as stale and may be
reclaimed. The watchdog is user-mode deterrence: an administrator can disable
the task, and a SYSTEM/offline attacker is still outside this model.

## P1/P2: signed release and version floor

`wenle update apply` now requires, before it stops the service or backs anything
up:

```text
manifest.txt
manifest.sig       detached Ed25519 signature (hex)
version.txt        version=M.m.p and security_epoch=N
update-pubkey.hex  provisioned in the install directory, never in the package
```

The signature covers:

```text
manifest.txt + "\n--version--\n" + version.txt
```

`apply` refuses:

```text
invalid signature
missing public key (fail closed)
version older than env!("CARGO_PKG_VERSION")
security_epoch below MIN_SECURITY_EPOCH
```

The unit tests generate a **test Ed25519 key** inside the test only. They prove
the mechanism (round-trip, tamper rejection, older-version rejection); the test
private key is not a production key and is not committed.

Production provisioning still needs:

```text
release private key kept outside the repository
update-pubkey.hex written by the installer or embedded in a protected binary
security_epoch raised for each security release
protected install directory/ACL for update-pubkey.hex
```

## Remaining bypasses

- `wenle update rollback` restores `.bak` files without the signature/version
  gate. It must be gated by a signed recovery policy before anti-downgrade is
  complete.
- A local administrator can replace the installed `wenle.exe` with an older
  signed binary; the old binary does not contain this gate.
- Offline/WinPE access can replace binaries or the public key.
- PPL/ELAM, kernel callbacks and a protected service process are still required
  for self-protection against Administrator/SYSTEM. These need Microsoft
  signing/ELAM qualification and are not implemented here.
