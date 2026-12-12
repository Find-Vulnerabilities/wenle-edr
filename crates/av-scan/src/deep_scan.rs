//! Optional CPU-emulator second opinion.
//!
//! The worker is `wenle-mwemu`, which owns the command line and trace parsing
//! for the external `mwemu.exe`. This module is deliberately the only place
//! that knows both the worker's CLI and how its JSON becomes a detection:
//! the GUI's manual scan and the realtime watcher must agree on what "the
//! emulator found something" means.
//!
//! It is off unless the configuration says otherwise. Every caller is expected
//! to ask for it only for a PE whose static verdict is suspicious or unknown;
//! running an emulator for every file would make the watcher unusable.

use std::path::{Path, PathBuf};

use av_core::{
    Detection, DetectionSource, Severity, Verdict, VerdictThresholds,
};

/// The default engine execution budget when the configuration names none.
const DEFAULT_SECONDS: u64 = 15;

/// Run the worker on one file and turn its summary into a detection.
///
/// `None` means no worker, no emulator engine, a failed run, no findings, or a
/// clean score. All of those leave the static report unchanged. This function
/// never returns `Clean` as a detection: a missing emulator must not make a
/// file look examined.
pub fn detection(
    path: &Path,
    thresholds: &VerdictThresholds,
    seconds: Option<u64>,
) -> Option<Detection> {
    let worker = worker_path()?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let out = std::env::temp_dir().join(format!(
        "wenle-deep-{}-{stamp}",
        std::process::id()
    ));
    let mut command = std::process::Command::new(&worker);
    // The worker is a console image. Without this flag the service starts it
    // with the service's own (invisible) console, and the engine it launches
    // gets a fresh console window that appears on the user's desktop.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
        .arg("--sample")
        .arg(path)
        .arg("--out")
        .arg(&out)
        .args(["--seconds", &seconds.unwrap_or(DEFAULT_SECONDS).to_string()]);
    let output = match command.output() {
        Ok(output) => output,
        Err(error) => {
            log::warn!("deep scan could not start {}: {error}", worker.display());
            return None;
        }
    };
    if !output.status.success() {
        log::warn!(
            "deep scan of {} failed: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        let _ = std::fs::remove_dir_all(&out);
        return None;
    }
    let summary: serde_json::Value = match serde_json::from_slice(&output.stdout) {
        Ok(value) => value,
        Err(error) => {
            log::warn!("deep scan of {} returned no JSON: {error}", path.display());
            let _ = std::fs::remove_dir_all(&out);
            return None;
        }
    };
    // The worker's contract is a normalized 0.0-1.0 score. Older summaries
    // used integers; accept both so a cached run is not silently read as 0.
    let raw_score = summary
        .get("score")
        .and_then(|value| value.as_f64())
        .unwrap_or(0.0);
    let flagged = raw_score >= 0.5;
    let score = if raw_score > 1.0 {
        raw_score.round().min(u16::MAX as f64) as u16
    } else if flagged {
        // The worker's own detection threshold is 0.5. A flagged run is a
        // conviction for the monitoring union, not a merely suspicious note.
        thresholds.malicious.max(100)
    } else {
        (raw_score * 100.0).round().min(u16::MAX as f64) as u16
    };
    let finding_count = summary
        .get("findings")
        .and_then(|value| value.as_array())
        .map(|findings| findings.len())
        .unwrap_or(0);
    let decisive = flagged
        || summary
            .get("decisive")
            .and_then(|value| value.as_array())
            .is_some_and(|items| !items.is_empty());
    let _ = std::fs::remove_dir_all(&out);
    if score == 0 && finding_count == 0 {
        return None;
    }
    let severity = if decisive || score >= thresholds.malicious {
        Severity::High
    } else {
        Severity::Medium
    };
    Some(Detection {
        rule_id: "sandbox/mwemu".to_string(),
        description: format!(
            "CPU emulation scored {score} with {finding_count} behavioural finding(s)"
        ),
        severity,
        source: DetectionSource::Behavior,
        score,
        threat: None,
        locations: Vec::new(),
        decisive,
        incontestable: decisive,
        container: None,
    })
}

/// Whether `path` is the PE shape the emulator accepts.
pub fn is_pe_candidate(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|extension| extension.to_str())
            .map(|extension| extension.to_ascii_lowercase())
            .as_deref(),
        Some("exe" | "dll" | "sys" | "scr" | "cpl" | "ocx" | "com")
    )
}

fn worker_path() -> Option<PathBuf> {
    let candidates = [
        std::env::var_os("WENLE_MWEMU_WORKER").map(PathBuf::from),
        Some(PathBuf::from(r"C:\WenleAV\wenle-mwemu.exe")),
        Some(PathBuf::from("wenle-mwemu.exe")),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|candidate| candidate.is_file())
}
