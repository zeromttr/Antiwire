fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = tonic_prost_build::Config::new();
    config.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);

    // The daemon only serves the API; its tests are the client.
    let client = std::env::var_os("CARGO_FEATURE_CLIENT").is_some();
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(client)
        .compile_with_config(config, &["proto/antiwire.proto"], &["proto"])?;
    Ok(())
}
