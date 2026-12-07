//! Print the effective-association routing decision for a few extensions.
//!
//! Run on the target machine after changing the default app:
//!     cargo run -p av-scan --example assoc_probe -- txt js

use std::path::Path;

fn main() {
    let extensions: Vec<String> = std::env::args()
        .skip(1)
        .chain(["txt".to_string(), "js".to_string()])
        .collect();
    for extension in extensions {
        let name = format!("probe.{extension}");
        println!(
            "{extension}: is_script={}",
            av_scan::script_model::is_script(Some(Path::new(&name)))
        );
    }
}
