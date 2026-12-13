use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime},
};
use wait_timeout::ChildExt;

const MAX_BYTES: u64 = 64 * 1024 * 1024;
const CHECK: &[u8] = b"Silkguard scanner check";

#[derive(Serialize, Deserialize)]
pub struct Config {
    pub origin: String,
    pub directory: PathBuf,
    pub scanner: Option<PathBuf>,
    pub database: Option<PathBuf>,
    #[serde(default)]
    pub amsi: bool,
    #[serde(default)]
    pub quarantine: bool,
}

#[derive(Deserialize)]
struct Message {
    op: String,
    path: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ready,
    Clean,
    Infected,
    Quarantined,
    Rejected,
    Error,
}

impl Config {
    pub fn ready(&self) -> bool {
        self.check(None).ok() == Some(Status::Clean)
    }

    fn check(&self, sample: Option<(&File, &Path)>) -> io::Result<Status> {
        if self.amsi {
            #[cfg(windows)]
            {
                if let Some((file, path)) = sample {
                    let mut data = Vec::new();
                    file.take(MAX_BYTES + 1).read_to_end(&mut data)?;
                    if data.len() as u64 != file.metadata()?.len() || data.len() as u64 > MAX_BYTES
                    {
                        return Ok(Status::Error);
                    }
                    if data.is_empty() {
                        return Ok(Status::Clean);
                    }
                    return crate::windows::amsi(&data, path.file_name().unwrap());
                }
                return crate::windows::amsi(CHECK, "check.txt".as_ref());
            }
            #[cfg(not(windows))]
            return Ok(Status::Error);
        }
        let Some(scanner) = &self.scanner else {
            return Ok(Status::Error);
        };
        if !scanner.is_absolute() {
            return Ok(Status::Error);
        }
        let mut cmd = Command::new(scanner);
        cmd.args([
            "--no-summary",
            "--infected",
            "--max-filesize=64M",
            "--max-scansize=128M",
            "--max-recursion=8",
            "--alert-exceeds-max=yes",
        ]);
        if let Some(db) = &self.database {
            let mut arg = std::ffi::OsString::from("--database=");
            arg.push(db);
            cmd.arg(arg);
        }
        let stdin = match sample {
            Some((file, _)) => Stdio::from(file.try_clone()?),
            None => Stdio::piped(),
        };
        // Never pass a request path or user-controlled options on the command line.
        let mut child = cmd
            .arg("-")
            .stdin(stdin)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        if let Some(mut input) = child.stdin.take() {
            if let Err(e) = input.write_all(CHECK) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
        let timeout = Duration::from_secs(if sample.is_some() { 90 } else { 45 });
        match child.wait_timeout(timeout) {
            Ok(Some(exit)) => Ok(match exit.code() {
                Some(0) => Status::Clean,
                Some(1) => Status::Infected,
                _ => Status::Error,
            }),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                Ok(Status::Error)
            }
        }
    }
}

#[derive(PartialEq)]
struct Identity {
    volume: u64,
    index: u64,
    links: u64,
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    changed: (i64, i64),
}

fn identity(file: &File) -> io::Result<Identity> {
    let meta = file.metadata()?;
    #[cfg(unix)]
    let (volume, index, links) = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino(), meta.nlink())
    };
    #[cfg(windows)]
    let (volume, index, links) = crate::windows::file_id(file)?;
    Ok(Identity {
        volume,
        index,
        links,
        len: meta.len(),
        modified: meta.modified()?,
        #[cfg(unix)]
        changed: {
            use std::os::unix::fs::MetadataExt;
            (meta.ctime(), meta.ctime_nsec())
        },
    })
}

pub fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(unix)]
    meta.is_symlink()
}

// Reject traversal, alternate streams, symlinks and directory junctions before opening.
fn open_download(root: &Path, path: &Path, _allow_move: bool) -> io::Result<Option<File>> {
    if !path.is_absolute() || !root.is_absolute() || crate::install::local_path(root)? != root {
        return Ok(None);
    }
    let Ok(relative) = path.strip_prefix(root) else {
        return Ok(None);
    };
    if relative.as_os_str().is_empty() {
        return Ok(None);
    }
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Ok(None);
        };
        #[cfg(windows)]
        if name.to_string_lossy().contains(':') {
            return Ok(None);
        }
        current.push(name);
        if is_link(&current.symlink_metadata()?) {
            return Ok(None);
        }
    }
    if !current.is_file() || crate::install::local_path(&current)? != current {
        return Ok(None);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
        };
        // The original handle keeps writes denied until the move completes.
        // Allow DELETE access for the verified rename handle only when opted in.
        let share = FILE_SHARE_READ | if _allow_move { FILE_SHARE_DELETE } else { 0 };
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(share);
    }
    let file = opts.open(&current)?;
    let meta = file.metadata()?;
    if !meta.is_file() || is_link(&meta) || meta.len() > MAX_BYTES {
        return Ok(None);
    }
    Ok(Some(file))
}

fn quarantine(base: &Path, root: &Path, path: &Path, expected: &Identity) -> io::Result<()> {
    let vault = base.join("quarantine");
    if !vault.exists() {
        let dir = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(&vault)?;
    }
    if is_link(&vault.symlink_metadata()?)
        || vault.canonicalize()?.starts_with(root.canonicalize()?)
    {
        return Err(io::Error::other("unsafe vault"));
    }
    let reserved = tempfile::Builder::new()
        .prefix("")
        .rand_bytes(24)
        .suffix(".blocked")
        .tempfile_in(&vault)?
        .into_temp_path();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Reopen with DELETE only for a positive verdict. Refuse all write/delete
        // sharing and verify the handle before using it, even if the name changed.
        let file = OpenOptions::new()
            .access_mode(0x80000000 | 0x10000)
            .custom_flags(0x00200000)
            .share_mode(1)
            .open(path)?;
        if is_link(&file.metadata()?)
            || identity(&file)? != *expected
            || crate::install::local_path(path)? != path
        {
            return Err(io::Error::other("download changed"));
        }
        let target = reserved.to_path_buf();
        reserved.close()?;
        crate::windows::move_handle(&file, &target)?;
    }
    #[cfg(unix)]
    {
        let file = open_download(root, path, false)?
            .ok_or_else(|| io::Error::other("invalid download"))?;
        if identity(&file)? != *expected {
            return Err(io::Error::other("download changed"));
        }
        let target = reserved.keep().map_err(|e| e.error)?;
        if let Err(e) = fs::rename(path, &target) {
            let _ = fs::remove_file(target);
            return Err(e);
        }
    }
    Ok(())
}

fn scan(
    config: &Config,
    base: &Path,
    path: &Path,
    inspect: impl FnOnce(&File, &Path) -> io::Result<Status>,
) -> io::Result<Status> {
    let root = &config.directory;
    let Some(file) = open_download(root, path, config.quarantine)? else {
        return Ok(Status::Rejected);
    };
    let before = identity(&file)?;
    if before.links != 1 || before.len > MAX_BYTES {
        return Ok(Status::Rejected);
    }
    let status = inspect(&file, path)?;
    let Some(current) = open_download(root, path, false)? else {
        return Ok(Status::Error);
    };
    if before != identity(&current)? {
        return Ok(Status::Error);
    }
    drop(current);
    // Keep the original open through the rename, pinning its identity.
    if status == Status::Infected
        && config.quarantine
        && quarantine(base, root, path, &before).is_ok()
    {
        return Ok(Status::Quarantined);
    }
    Ok(status)
}

fn request(config: &Config, base: &Path, input: &mut impl Read) -> io::Result<Option<Status>> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let size = u32::from_ne_bytes(header);
    if !(1..=32768).contains(&size) {
        return Ok(None);
    }
    let mut body = vec![0; size as usize];
    input.read_exact(&mut body)?;
    let Ok(msg) = serde_json::from_slice::<Message>(&body) else {
        return Ok(Some(Status::Rejected));
    };
    Ok(Some(match (msg.op.as_str(), msg.path) {
        ("status", _) if config.ready() => Status::Ready,
        ("status", _) => Status::Error,
        ("scan", Some(path)) => scan(config, base, &path, |f, p| config.check(Some((f, p))))?,
        _ => Status::Rejected,
    }))
}

pub fn serve(base: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let config: Config = serde_json::from_slice(&fs::read(base.join("config.json"))?)?;
    if std::env::args_os().nth(1).as_deref() != Some(config.origin.as_ref()) {
        return Ok(());
    }
    let Some(status) =
        request(&config, base, &mut io::stdin().lock()).unwrap_or(Some(Status::Error))
    else {
        return Ok(());
    };
    let data = serde_json::to_vec(&serde_json::json!({"status":status}))?;
    let mut out = io::stdout().lock();
    out.write_all(&(data.len() as u32).to_ne_bytes())?;
    out.write_all(&data)?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quarantine_rejects_replaced_file() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let base = crate::install::local_path(tmp.path())?;
        let root = base.join("Downloads");
        fs::create_dir(&root)?;
        let path = root.join("sample");
        fs::write(&path, b"before")?;
        let before = identity(&File::open(&path)?)?;
        fs::rename(&path, root.join("old"))?;
        fs::write(&path, b"second")?;
        assert!(quarantine(&base, &root, &path, &before).is_err());
        assert_eq!(fs::read(path)?, b"second");
        assert_eq!(fs::read_dir(base.join("quarantine"))?.count(), 0);
        Ok(())
    }

    #[test]
    fn file_scope_and_opt_in_quarantine() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let base = crate::install::local_path(tmp.path())?;
        let root = base.join("Downloads");
        fs::create_dir(&root)?;
        let path = root.join("отчёт.txt");
        fs::write(&path, CHECK)?;
        let mut config = Config {
            directory: root.clone(),
            origin: String::new(),
            scanner: None,
            database: None,
            amsi: false,
            quarantine: false,
        };
        let inspect = |_: &File, _: &Path| Ok(Status::Infected);
        for bad in [
            base.join("file"),
            root.join("../file"),
            PathBuf::from("file"),
        ] {
            assert_eq!(scan(&config, &base, &bad, inspect)?, Status::Rejected);
        }
        let alias = root.join("alias");
        fs::hard_link(&path, &alias)?;
        assert_eq!(scan(&config, &base, &path, inspect)?, Status::Rejected);
        fs::remove_file(alias)?;
        let large = root.join("large");
        File::create(&large)?.set_len(MAX_BYTES + 1)?;
        assert_eq!(scan(&config, &base, &large, inspect)?, Status::Rejected);
        assert_eq!(scan(&config, &base, &path, inspect)?, Status::Infected);
        assert!(path.exists());
        config.quarantine = true;
        assert_eq!(scan(&config, &base, &path, inspect)?, Status::Quarantined);
        assert!(!path.exists());
        let dest = fs::read_dir(base.join("quarantine"))?
            .next()
            .unwrap()?
            .path();
        assert_eq!(dest.extension().unwrap(), "blocked");
        assert_eq!(fs::read(dest)?, CHECK);
        Ok(())
    }
}
