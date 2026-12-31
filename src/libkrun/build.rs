use std::env;

fn main() -> Result<(), env::VarError> {
    let target_os = env::var("CARGO_CFG_TARGET_OS")?;
    println!("cargo:rustc-check-cfg=cfg(native_device_driver)");
    if target_os == "linux"
        && env::var("CARGO_CFG_TARGET_ARCH")? == "x86_64"
        && env::var_os("CARGO_FEATURE_BLK").is_some()
        && env::var_os("CARGO_FEATURE_NET").is_some()
        && env::var_os("CARGO_FEATURE_TEE").is_none()
        && env::var_os("CARGO_FEATURE_AWS_NITRO").is_none()
    {
        println!("cargo:rustc-cfg=native_device_driver");
    }
    if target_os == "macos" {
        println!("cargo:rustc-link-lib=framework=Hypervisor");
    }

    let major = env::var("CARGO_PKG_VERSION_MAJOR")?;

    let variant = if env::var("CARGO_FEATURE_AWS_NITRO").is_ok() {
        "-awsnitro"
    } else if env::var("CARGO_FEATURE_AMD_SEV").is_ok() {
        "-sev"
    } else if env::var("CARGO_FEATURE_TDX").is_ok() {
        "-tdx"
    } else {
        ""
    };

    if target_os == "linux" {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libkrun{variant}.so.{major}");
    } else if target_os == "macos" {
        let minor = env::var("CARGO_PKG_VERSION_MINOR")?;
        println!(
            "cargo:rustc-cdylib-link-arg=-Wl,-install_name,libkrun{variant}.{major}.dylib,-compatibility_version,{major}.0.0,-current_version,{major}.{minor}.0",
        );
    }
    Ok(())
}
