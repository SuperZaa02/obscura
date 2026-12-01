fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    let proto_dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?)
        .join("../../../shared/proto");
    // Rust 2024 marks process-environment mutation as unsafe because it is not
    // thread-safe when other code concurrently reads the environment.
    unsafe { std::env::set_var("PROTOC", protoc) };
    prost_build::Config::new()
        .compile_protos(&[proto_dir.join("v1/obscura.proto")], &[proto_dir])?;
    println!("cargo:rerun-if-changed=../../../shared/proto/v1/obscura.proto");
    Ok(())
}
