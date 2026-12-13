mod host;
mod install;
#[cfg(windows)]
mod windows;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    if exe.file_stem() == Some("silkguard-host".as_ref()) {
        host::serve(exe.parent().unwrap())
    } else {
        install::run(&exe)
    }
}
