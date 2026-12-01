use std::env;
use std::path::PathBuf;

fn main() {
    tauri_build::build();

    // Take over how the Windows resource tauri-build just compiled — icon,
    // version info and the common-controls v6 manifest — reaches the crate's
    // targets.
    //
    // tauri-build links it into the BINARY targets only: embed-resource's
    // `compile` emits `cargo:rustc-link-arg-bins=<OUT_DIR>/resource.lib`. This
    // crate's lib test executable imports the same comctl32 v6 entry points
    // through the Tauri runtime (TaskDialogIndirect, Set/RemoveWindowSubclass,
    // DefSubclassProc — tao, muda, rfd, tray-icon, wry); without the manifest
    // the loader binds comctl32 5.82 and the process dies before main with
    // STATUS_ENTRYPOINT_NOT_FOUND (0xC0000139) — nextest cannot even list the
    // tests. Every windows-smoke run since that step was added failed this
    // way.
    //
    // Cargo has no link argument that reaches a lib's unit-test harness and
    // nothing else: the only one that reaches it is `cargo:rustc-link-arg`,
    // which the binaries receive as well, and link.exe rejects the same
    // resource twice (LNK1123, failure during conversion to COFF — lld does
    // not mind, which is why a cross-build never shows it). So the binaries'
    // own instruction is made a no-op instead of adding a second copy: the
    // resource moves to `window-resource.lib`, which every linking target of
    // the crate receives exactly once, and the file tauri-build's bins
    // instruction still names becomes a sectionless COFF object — a valid,
    // empty linker input. Production binaries keep icon, version info and
    // manifest unchanged; the test harness gains the manifest.
    //
    // Verified off-Windows through cargo-xwin: the cross-built test
    // executable carries the "Microsoft.Windows.Common-Control" dependency
    // text, and the cross-built binaries carry it exactly once.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let out_dir =
            PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR for build scripts"));
        let binaries_instruction_target = out_dir.join("resource.lib");
        let resource = out_dir.join("window-resource.lib");
        std::fs::copy(&binaries_instruction_target, &resource)
            .expect("copy the Windows resource tauri-build compiled (OUT_DIR/resource.lib) to window-resource.lib");
        let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("cargo sets CARGO_CFG_TARGET_ARCH");
        std::fs::write(
            &binaries_instruction_target,
            empty_coff_object(&arch).expect("a COFF machine id for the target"),
        )
        .expect("replace OUT_DIR/resource.lib with a sectionless COFF object");
        println!("cargo:rustc-link-arg={}", resource.display());
    }
}

/// A valid COFF object with no sections: the linker accepts it and it
/// contributes nothing. The machine id is the only field that matters.
fn empty_coff_object(target_arch: &str) -> Result<[u8; 20], String> {
    let machine: u16 = match target_arch {
        "x86_64" => 0x8664,
        "aarch64" => 0xAA64,
        "x86" => 0x014C,
        other => return Err(format!("no COFF machine id for target arch {other}")),
    };
    let mut bytes = [0u8; 20];
    bytes[0..2].copy_from_slice(&machine.to_le_bytes());
    // Everything else stays zero: no sections, no timestamp, no symbol
    // table, no optional header, no characteristics.
    Ok(bytes)
}
