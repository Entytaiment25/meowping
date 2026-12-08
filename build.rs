fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        windows::compile_resources_file();
    }

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        for flag in [
            "-no_data_const",
            "-no_function_starts",
            "-no_data_in_code_info",
        ] {
            println!("cargo:rustc-link-arg-bins=-Wl,{flag}");
        }
    }
}

mod windows {
    use std::env;
    use std::fs;
    use std::path::PathBuf;

    pub fn compile_resources_file() {
        println!("cargo:rerun-if-changed=resources.rc");

        let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
        let major = env!("CARGO_PKG_VERSION_MAJOR");
        let minor = env!("CARGO_PKG_VERSION_MINOR");
        let patch = env!("CARGO_PKG_VERSION_PATCH");
        let full = env!("CARGO_PKG_VERSION");
        let description = env!("CARGO_PKG_DESCRIPTION");
        let author = env!("CARGO_PKG_AUTHORS");
        let name = env!("CARGO_PKG_NAME");

        fs::write(
            out_dir.join("versions.h"),
            format!(
                "
    #define VERSION_MAJOR {major}
    #define VERSION_MINOR {minor}
    #define VERSION_PATCH {patch}
    #define VERSION_FULL \"{full}\"
    #define VERSION_DESCRIPTION  \"{description}\"
    #define VERSION_AUTHOR  \"{author}\"
    #define VERSION_NAME \"{name}\"
    "
            ),
        )
        .unwrap();

        let resource_file = out_dir.join("resources.rc");
        fs::copy("resources.rc", &resource_file).unwrap();

        embed_resource::compile(&resource_file, embed_resource::NONE)
            .manifest_optional()
            .unwrap();
    }
}
