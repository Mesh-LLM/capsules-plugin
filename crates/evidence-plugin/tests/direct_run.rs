//! The plugin binary run by hand prints help and exits 0, touching no files
//! (capsules-plugin#394). Started by the host (endpoint set) it still serves;
//! `help_wanted` in `main.rs` has the unit test for that branch.

mod support;

use std::process::Command;

const PLUGIN_BIN: &str = env!("CARGO_BIN_EXE_capsules");

fn run_by_hand(args: &[&str]) -> (std::process::Output, support::Scratch) {
    let dir = support::folder("capsules-direct-run-");
    let out = Command::new(PLUGIN_BIN)
        .args(args)
        .current_dir(&dir)
        .env_remove("MESH_LLM_PLUGIN_ENDPOINT")
        .env("HOME", &dir)
        .env("XDG_DATA_HOME", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .output()
        .unwrap();
    (out, dir)
}

fn empty(dir: &std::path::Path) -> bool {
    std::fs::read_dir(dir).unwrap().next().is_none()
}

#[test]
fn with_help_it_prints_help_and_exits_zero_touching_nothing() {
    for args in [&["--help"][..], &["-h"][..], &[][..]] {
        let (out, dir) = run_by_hand(args);
        assert!(out.status.success(), "{args:?}: {:?}", out.status);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("mesh-llm plugin") && text.contains("\"confirm\": true"),
            "{args:?}: {text}"
        );
        assert!(empty(&dir), "{args:?} wrote into its directories");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
