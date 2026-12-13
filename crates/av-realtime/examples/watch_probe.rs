//! Minimal live probe for the realtime `DirectoryWatch`.
//!
//! Run it on a machine that should notify: it arms a watch on the directory
//! given as argv[1], creates a uniquely named file, and prints the first event
//! that arrives (or a timeout). It exists to separate the watch layer from the
//! service's scanner layer when a live VM shows `watching` but no scans.

use std::path::PathBuf;
use std::time::Duration;

use av_realtime::{DirectoryWatch, ExclusionSet, WatchPlan};

fn main() {
    let root = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir());
    let plan = WatchPlan {
        roots: vec![root.clone()],
        exclusions: ExclusionSet::default(),
        scan_on_write: true,
        window: Duration::from_millis(200),
        skipped: Vec::new(),
        unhonoured: Vec::new(),
        disabled_by: None,
    };
    let watch = match DirectoryWatch::start(&plan) {
        Ok(watch) => watch,
        Err(error) => {
            eprintln!("watch start failed: {error}");
            std::process::exit(2);
        }
    };
    let file = root.join(format!("watch-probe-{}.txt", std::process::id()));
    std::fs::write(&file, b"probe").expect("write probe file");
    match watch.events().recv_timeout(Duration::from_secs(5)) {
        Ok(event) => println!("EVENT {event:?}"),
        Err(error) => println!("TIMEOUT {error:?}"),
    }
    let _ = std::fs::remove_file(&file);
    watch.stop();
}
