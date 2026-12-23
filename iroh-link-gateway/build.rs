//! Embeds the Windows manifest, so the gateway opens no console window outside a terminal.

fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        embed_manifest::embed_manifest_file("iroh-link-gateway.exe.manifest")
            .expect("embed the manifest");
    }
    println!("cargo:rerun-if-changed=iroh-link-gateway.exe.manifest");
}
