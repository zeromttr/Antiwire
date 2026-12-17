//! The `antiwire-daemon` executable. Everything it does is in the library.

fn main() -> anyhow::Result<std::process::ExitCode> {
    antiwire_daemon::run()
}
