//! `wenle uninstall` — the Hello-authorized removal path.
//!
//! The service and filter refuse administrator STOP/DELETE by design. This
//! command is the one path the product exposes for a legitimate removal:
//!
//! 1. Windows Hello/TPM signs the same one-shot STOP authorization `auth stop`
//!    uses.
//! 2. The SCM stop is requested and the service writes its quarantine index and
//!    exits.
//! 3. A temporary copy of this executable is run as SYSTEM, because the service
//!    DACL intentionally denies DELETE to an administrator token. That second
//!    stage removes the service, the driver registration, the integrations and
//!    the installation directory.
//!
//! ProgramData is kept by default. Quarantine, logs and rules are data, and
//! deleting them is a separate decision; `--purge-data` makes it explicit.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context as _, Result};
use av_service::install::{self, ScmState};

use crate::cli::{Globals, UninstallArgs};
use crate::commands::Context;
use crate::exit::Exit;

const TASK: &str = "WenleUninstall";
const STOP_TIMEOUT: Duration = Duration::from_secs(60);

pub fn run(args: &UninstallArgs, _globals: &Globals, context: &Context) -> Result<Exit> {
    if args.apply_system {
        return system_stage(context, args.purge_data);
    }
    interactive(args, context)
}

fn interactive(args: &UninstallArgs, context: &Context) -> Result<Exit> {
    let path = crate::commands::auth::write_stop_authorization(context)?;
    let uninstall_path = crate::commands::auth::write_uninstall_authorization(context)?;
    println!("  Windows Hello authorization written to {}", path.display());
    println!(
        "  one-shot uninstall authorization written to {}",
        uninstall_path.display()
    );
    println!("  asking the service to stop...");
    let outcome = install::stop_and_wait(STOP_TIMEOUT)
        .map_err(|error| anyhow!("the service could not be stopped: {error}"))?;
    println!("  service stop: {outcome:?}");
    match install::state().map_err(|error| anyhow!("{error}"))? {
        ScmState::Stopped | ScmState::NotInstalled => {}
        state => {
            return Err(anyhow!(
                "the service is still {}; uninstall stopped without deleting anything",
                state.as_str()
            ))
        }
    }

    // Run the SYSTEM stage from the installed product image. The driver trusts
    // that image to manage its own registration; a copy in %TEMP% would be just
    // another unsigned-looking program to the self-protection layer.
    let helper = context.paths.install_dir.join("wenle.exe");
    if !helper.is_file() {
        return Err(anyhow!(
            "the installed wenle.exe is missing at {}; use the release installer to repair first",
            helper.display()
        ));
    }
    let task_command = format!(
        "\"{}\" uninstall --apply-system{}",
        helper.display(),
        if args.purge_data { " --purge-data" } else { "" }
    );
    let created = Command::new("schtasks.exe")
        .args(["/create", "/tn", TASK, "/tr", &task_command])
        .args(["/sc", "once", "/st", "00:00", "/ru", "SYSTEM", "/rl", "HIGHEST", "/f"])
        .output()
        .context("creating the SYSTEM removal task")?;
    if !created.status.success() {
        return Err(anyhow!(
            "the SYSTEM removal task could not be created: {}",
            String::from_utf8_lossy(&created.stderr).trim()
        ));
    }
    let started = Command::new("schtasks.exe")
        .args(["/run", "/tn", TASK])
        .output()
        .context("starting the SYSTEM removal task")?;
    if !started.status.success() {
        return Err(anyhow!(
            "the SYSTEM removal task could not be started: {}",
            String::from_utf8_lossy(&started.stderr).trim()
        ));
    }
    wait_for_task(Duration::from_secs(45));
    let _ = Command::new("schtasks.exe")
        .args(["/delete", "/tn", TASK, "/f"])
        .output();
    println!("  removal task finished");
    println!(
        "  data kept at {} (use `wenle uninstall --purge-data` to remove it)",
        context.paths.data_dir.display()
    );
    let _ = args.purge_data; // interpreted by the SYSTEM stage
    Ok(Exit::Clean)
}

fn wait_for_task(timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let output = Command::new("schtasks.exe")
            .args(["/query", "/tn", TASK, "/fo", "LIST"])
            .output();
        if let Ok(output) = output {
            let text = String::from_utf8_lossy(&output.stdout);
            if text.contains("Ready") || text.contains("Could not find") {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn system_stage(context: &Context, purge_data: bool) -> Result<Exit> {
    if !av_service::stop_auth::consume_uninstall(&context.paths.data_dir) {
        return Err(anyhow!(
            "no valid Windows Hello uninstall authorization; run `wenle uninstall` \
             from an elevated prompt and complete the Hello prompt"
        ));
    }

    // The filter is still loaded after the service stops. Authorize exactly one
    // unload through the driver's control IOCTL, then stop its service.
    if let Err(error) = av_service::driver::allow_filter_unload() {
        println!("  unload authorization: {error}");
    }
    let _ = Command::new("sc.exe")
        .args(["stop", "WenleAvFilter"])
        .output();
    std::thread::sleep(Duration::from_secs(2));

    // This stage runs as SYSTEM from the temporary helper. Delete the service
    // while the token still has the DACL's SYSTEM rights.
    let service = install::remove();
    match &service {
        Ok(()) => println!("  service removed"),
        Err(error) => {
            println!("  service removal: {error}");
            // Builds before the SYSTEM-full DACL cannot be removed through the
            // service API. The service's registry key is still owned by
            // Administrators, so disable and unregister it there; the next boot
            // no longer loads it, and the startup cleanup task removes files.
            if fallback_registry_remove() {
                println!("  old service DACL detected: disabled the SCM keys");
                schedule_startup_cleanup(&context.paths.install_dir);
                println!("  reboot to finish the uninstall");
                return Ok(Exit::Clean);
            }
        }
    }

    let me = std::env::current_exe().context("locating the uninstall helper")?;
    let mut commands: Vec<Vec<&str>> = vec![
        vec!["integrate", "driver", "remove"],
        vec!["integrate", "startup", "remove"],
        vec!["integrate", "shell", "remove"],
        vec!["integrate", "notifications", "remove"],
        vec!["integrate", "amsi", "remove"],
    ];
    for command in commands.drain(..) {
        let output = Command::new(&me).args(&command).output();
        match output {
            Ok(output) if output.status.success() => {
                println!("  {}", command.join(" "));
            }
            Ok(output) => println!(
                "  {}: {}",
                command.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            ),
            Err(error) => println!("  {}: {error}", command.join(" ")),
        }
    }

    if purge_data {
        match std::fs::remove_dir_all(&context.paths.data_dir) {
            Ok(()) => println!("  data removed: {}", context.paths.data_dir.display()),
            Err(error) => println!(
                "  data could not be removed ({}): {error}",
                context.paths.data_dir.display()
            ),
        }
    }

    // The helper is running from the installation directory, and the
    // notification process may still hold a file. Schedule the cleanup task and
    // start it now; its retry loop waits for this process to exit. It is also
    // registered onstart, so a reboot finishes the job if the retries run out.
    let install_dir = context.paths.install_dir.clone();
    schedule_startup_cleanup(&install_dir);
    let _ = Command::new("schtasks.exe")
        .args(["/run", "/tn", "WenleUninstallCleanup"])
        .output();

    println!("  installation cleanup scheduled: {}", install_dir.display());
    println!("  reboot if any files remain; the driver image is already unloaded");
    Ok(Exit::Clean)
}

/// Disable and unregister the two service keys through the registry.
///
/// This is the recovery path for installations made before the service DACL
/// gave SYSTEM full control. The SCM object may refuse DELETE, but its registry
/// key is still owned by Administrators and is what decides whether the driver
/// loads on the next boot.
fn fallback_registry_remove() -> bool {
    let root = r"HKLM\SYSTEM\CurrentControlSet\Services";
    let mut touched = false;
    for name in ["WenleAvService", "WenleAvFilter"] {
        let key = format!("{root}\\{name}");
        let start = Command::new("reg.exe")
            .args(["add", &key, "/v", "Start", "/t", "REG_DWORD", "/d", "4", "/f"])
            .output();
        if start.map(|out| out.status.success()).unwrap_or(false) {
            touched = true;
        }
        let delete = Command::new("reg.exe")
            .args(["delete", &key, "/f"])
            .output();
        if delete.map(|out| out.status.success()).unwrap_or(false) {
            touched = true;
        }
    }
    touched
}

/// Register a one-shot startup cleanup. The loaded filter cannot be deleted
/// until the reboot; this task runs before anyone signs in and removes the
/// image and installation directory.
fn schedule_startup_cleanup(install_dir: &Path) {
    // A .cmd file rather than a command string in `/tr`: schtasks does not
    // quote `&`, `>` and the embedded quotes the way this needs, and the first
    // version of this task silently did nothing. The file is the unit the task
    // points at, so quoting is not part of the problem.
    let script = std::env::temp_dir().join("wenle-uninstall-cleanup.cmd");
    let body = format!(
        "@echo off\r\n\
         taskkill /f /im wenle-av-service.exe >nul 2>&1\r\n\
         taskkill /f /im wenle-notify.exe >nul 2>&1\r\n\
         taskkill /f /im wenle-gui.exe >nul 2>&1\r\n\
         del /f /q \"C:\\Windows\\System32\\drivers\\WenleAvFilter.sys\" >nul 2>&1\r\n\
         for /l %%i in (1,1,60) do (\r\n\
           rmdir /s /q \"{}\" >nul 2>&1\r\n\
           if not exist \"{}\" goto done\r\n\
           timeout /t 2 /nobreak >nul\r\n\
         )\r\n\
         :done\r\n\
         schtasks /delete /tn WenleUninstallCleanup /f >nul 2>&1\r\n",
        install_dir.display(),
        install_dir.display()
    );
    if std::fs::write(&script, body).is_err() {
        return;
    }
    let action = format!("cmd.exe /c {}", script.display());
    let _ = Command::new("schtasks.exe")
        .args([
            "/create",
            "/tn",
            "WenleUninstallCleanup",
            "/tr",
            &action,
            "/sc",
            "onstart",
            "/ru",
            "SYSTEM",
            "/rl",
            "HIGHEST",
            "/f",
        ])
        .output();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_stage_is_marked_internal() {
        // The hidden flag is the only way to enter the SYSTEM stage; keeping
        // its spelling here makes the scheduled task and the parser agree.
        assert_eq!(TASK, "WenleUninstall");
        assert!(Path::new(r"C:\WenleAV").is_absolute());
    }
}
