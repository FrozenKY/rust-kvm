use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(PathBuf::from("rc.exe"));
    }
    let kits_bin = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut candidates: Vec<PathBuf> = fs::read_dir(&kits_bin)
        .ok()?
        .flatten()
        .map(|e| e.path().join("x64").join("rc.exe"))
        .filter(|p| p.exists())
        .collect();
    candidates.sort();
    candidates.pop()
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    // 1. Embed ComCtl32 v6 + PerMonitorV2 DPI manifest
    let manifest = manifest_dir.join("app.manifest");
    println!("cargo:rerun-if-changed={}", manifest.display());
    println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());

    // 2. Compile & embed application icon resource (assets/rust-kvm.ico)
    let rc_file = manifest_dir.join("app.rc");
    let ico_file = manifest_dir.join("assets").join("rust-kvm.ico");
    println!("cargo:rerun-if-changed={}", rc_file.display());
    println!("cargo:rerun-if-changed={}", ico_file.display());

    if ico_file.exists() {
        let rc_exe = find_rc_exe().expect("Windows SDK rc.exe not found");
        let res_out = out_dir.join("app.res");
        let status = Command::new(&rc_exe)
            .current_dir(&manifest_dir)
            .arg("/nologo")
            .arg("/fo")
            .arg(&res_out)
            .arg(&rc_file)
            .status()
            .expect("failed to launch rc.exe");
        assert!(status.success(), "rc.exe failed to compile app.rc");
        println!("cargo:rustc-link-arg={}", res_out.display());
    }
}
