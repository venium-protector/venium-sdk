use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=VENIUM_SDK_LIB_DIR");
    println!("cargo:rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_PLAIN").is_some() {
        return;
    }

    assert_eq!(
        env::var("CARGO_CFG_TARGET_OS").as_deref(),
        Ok("windows"),
        "Venium native libraries require Windows. Use the plain feature on other targets."
    );
    let bits = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "64",
        Ok("x86") => "32",
        arch => panic!("Venium requires an x86 or x86_64 Windows target, got {arch:?}"),
    };
    let dynamic_sdk = env::var_os("CARGO_FEATURE_DYNAMIC_SDK").is_some();
    let name = if dynamic_sdk {
        format!("VeniumSDK{bits}.lib")
    } else {
        format!("vn_sdk{bits}.lib")
    };
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let candidates = env::var_os("VENIUM_SDK_LIB_DIR")
        .filter(|path| !path.is_empty())
        .map(|path| manifest.join(path))
        .into_iter()
        .chain([
            manifest.join("lib"),
            manifest.join("../C/lib"),
            manifest.join(format!("../../bin/{bits}/Release")),
            manifest.join("../../bin/SDK/C/lib"),
            manifest.join("../../dist/SDK/C/lib"),
        ]);
    for dir in candidates {
        let file = dir.join(&name);
        if file.is_file() {
            println!("cargo:rustc-link-search=native={}", dir.display());
            println!("cargo:rerun-if-changed={}", file.display());
            // The static development stub requests LIBCMT but uses only Win32
            // APIs and memset. Honor Rust's selected CRT in package link targets.
            let target_features = env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
            if !dynamic_sdk
                && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
                && !target_features.split(',').any(|f| f == "crt-static")
            {
                println!("cargo:rustc-link-arg=/NODEFAULTLIB:LIBCMT");
            }
            return;
        }
    }
    panic!("Cannot locate {name}. Set VENIUM_SDK_LIB_DIR to the directory containing it.");
}
