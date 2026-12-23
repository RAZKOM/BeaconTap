//! Gives the exe its icon and version details: what Explorer, Task Manager and the UAC prompt
//! show. The version comes from Cargo.toml.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/beacontap.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winres::WindowsResource::new();
    res.set_icon("assets/beacontap.ico")
        .set("ProductName", "BeaconTap")
        // Task Manager uses this as the program's name.
        .set("FileDescription", "BeaconTap")
        .set("CompanyName", "RAZKOM")
        .set("LegalCopyright", "Copyright (c) 2026 RAZKOM. MIT License.")
        .set("OriginalFilename", "beacontap.exe");
    res.compile().expect("compile the Windows resources");
}
