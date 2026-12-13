use crate::host::{is_link, Config};
use clap::Parser;
use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

const NAME: &str = "org.silkguard.scanner";

#[derive(Parser)]
#[command(about = "Register the Silkguard scanner for one Chrome extension in this account")]
struct Options {
    extension_id: String,
    #[arg(long)]
    downloads: Option<PathBuf>,
    #[arg(long, conflicts_with = "amsi")]
    scanner: Option<PathBuf>,
    #[arg(long, conflicts_with = "amsi")]
    database: Option<PathBuf>,
    #[arg(long)]
    amsi: bool,
    #[arg(long)]
    quarantine: bool,
    #[arg(long)]
    chromium: bool,
}

pub fn local_path(path: &Path) -> io::Result<PathBuf> {
    let resolved = path.canonicalize()?;
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let Some(Component::Prefix(prefix)) = resolved.components().next() else {
            return Err(io::Error::other("expected local path"));
        };
        match prefix.kind() {
            Prefix::VerbatimDisk(_) => {
                let text = resolved
                    .to_str()
                    .ok_or_else(|| io::Error::other("invalid path"))?;
                return Ok(PathBuf::from(&text[4..]));
            }
            Prefix::Disk(_) => (),
            _ => return Err(io::Error::other("expected local disk")),
        }
    }
    Ok(resolved)
}

fn private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    if is_link(&path.symlink_metadata()?) {
        return Err(io::Error::other("linked installation directory"));
    }
    Ok(())
}

fn write_json(path: &Path, value: &impl serde::Serialize) -> io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.flush()?;
    file.persist(path).map_err(|e| e.error)?;
    Ok(())
}

pub fn run(exe: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let options = Options::parse();
    let id = options.extension_id;
    if id.len() != 32 || !id.bytes().all(|b| matches!(b, b'a'..=b'p')) {
        return Err("Expected a 32-letter Chrome extension ID".into());
    }
    if options.amsi && !cfg!(windows) {
        return Err("AMSI requires Windows".into());
    }
    let home = local_path(&env::home_dir().ok_or("Missing home directory")?)?;
    let downloads = local_path(&options.downloads.unwrap_or_else(|| home.join("Downloads")))?;
    let dir = home.join(".silkguard").join("scanner");
    if !downloads.is_dir()
        || downloads.parent().is_none()
        || dir.starts_with(&downloads)
        || downloads.starts_with(&dir)
    {
        return Err("Choose a dedicated local downloads directory outside the installation".into());
    }
    let scanner = if options.amsi {
        None
    } else {
        let path = options
            .scanner
            .or_else(|| {
                env::split_paths(&env::var_os("PATH")?)
                    .filter(|p| p.is_absolute())
                    .map(|p| p.join(format!("clamscan{}", env::consts::EXE_SUFFIX)))
                    .find(|p| p.is_file())
            })
            .ok_or("Install ClamAV or use --scanner")?;
        if !path.is_file() {
            return Err("Invalid scanner".into());
        }
        Some(local_path(&path)?)
    };
    let config = Config {
        origin: format!("chrome-extension://{id}/"),
        scanner,
        directory: downloads,
        database: options.database.as_deref().map(local_path).transpose()?,
        amsi: options.amsi,
        quarantine: options.quarantine,
    };
    if !config.ready() {
        return Err("Scanner self-test failed. Check the provider and database.".into());
    }
    let manifest = install(exe, &home, options.chromium, &config)?;
    #[cfg(windows)]
    crate::windows::register(
        if options.chromium {
            "Chromium"
        } else {
            r"Google\Chrome"
        },
        NAME,
        &manifest,
    )?;
    println!("Registered {}", manifest.display());
    Ok(())
}

fn install(
    exe: &Path,
    home: &Path,
    chromium: bool,
    config: &Config,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = home.join(".silkguard").join("scanner");
    private_dir(dir.parent().unwrap())?;
    private_dir(&dir)?;
    let host = dir.join(format!("silkguard-host{}", env::consts::EXE_SUFFIX));
    let binary = tempfile::NamedTempFile::new_in(&dir)?;
    fs::copy(exe, binary.path())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(binary.path(), fs::Permissions::from_mode(0o700))?;
    }
    binary.persist(&host)?;
    write_json(&dir.join("config.json"), &config)?;
    #[cfg(windows)]
    let folder = {
        let _ = chromium;
        dir
    };
    #[cfg(not(windows))]
    let folder = {
        #[cfg(target_os = "macos")]
        let browser = home.join("Library/Application Support").join(if chromium {
            "Chromium"
        } else {
            "Google/Chrome"
        });
        #[cfg(not(target_os = "macos"))]
        let browser = home.join(".config").join(if chromium {
            "chromium"
        } else {
            "google-chrome"
        });
        let p = browser.join("NativeMessagingHosts");
        private_dir(&p)?;
        p
    };
    let manifest = folder.join(format!("{NAME}.json"));
    write_json(
        &manifest,
        &serde_json::json!({"name":NAME,"description":"Silkguard scanner","path":host,
        "type":"stdio","allowed_origins":[config.origin]}),
    )?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn install_and_update_in_temporary_profile() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let home = local_path(temp.path())?;
        let exe = home.join("test-installer");
        fs::write(&exe, b"test binary")?;
        let config = Config {
            origin: format!("chrome-extension://{}/", "a".repeat(32)),
            amsi: cfg!(windows),
            scanner: None,
            database: None,
            directory: home.join("Downloads"),
            quarantine: false,
        };
        let manifest = install(&exe, &home, false, &config)?;
        let json: serde_json::Value = serde_json::from_slice(&fs::read(&manifest)?)?;
        assert_eq!(json["allowed_origins"], serde_json::json!([config.origin]));
        let path = PathBuf::from(json["path"].as_str().unwrap());
        assert!(path.starts_with(&home));
        assert_eq!(fs::read(&path)?, b"test binary");
        fs::write(&exe, b"updated binary")?;
        assert_eq!(install(&exe, &home, false, &config)?, manifest);
        assert_eq!(fs::read(path)?, b"updated binary");
        Ok(())
    }
}
