//! Validate and filter data before sending plain records back to Chrome.
use super::{ad_line, bytes, domain, output, plain};
use std::collections::BTreeSet;
use std::sync::OnceLock;

static PROTECTED: OnceLock<BTreeSet<Vec<u8>>> = OnceLock::new();

// Protect feed sources, shared hosting roots and their parent domains.
#[no_mangle]
pub extern "C" fn set_protected(len: usize) -> bool {
    let mut names = BTreeSet::new();
    for host in bytes(len).split(|b| *b == b'\n') {
        for suffix in suffixes(host) {
            names.insert(suffix.to_vec());
        }
    }
    !names.is_empty() && PROTECTED.set(names).is_ok()
}

fn suffixes(host: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::successors(Some(host), |h| {
        h.iter().position(|c| *c == b'.').map(|i| &h[i + 1..])
    })
    .take_while(|h| h.contains(&b'.'))
}

#[no_mangle]
pub extern "C" fn parse(len: usize, kind: u32) -> i32 {
    let Some(protected) = PROTECTED.get() else {
        return -1;
    };
    let data = bytes(len);
    let title: &[u8] = match kind {
        0 => b"",
        1 => b"! Title: EasyList\n",
        2 => b"! Title: EasyPrivacy\n",
        3 => b"! Title: RU, UA, UZ, KZ\n",
        _ => return -2,
    };
    let ads = kind != 0;
    if ads
        && (!data.starts_with(b"[Adblock Plus ") || !data.windows(title.len()).any(|s| s == title))
    {
        return -2;
    }
    // Borrow normalized slices. In particular, never allocate a string for every
    // suffix of every external exception. Retain the original case of paths.
    let lower = data.to_ascii_lowercase();
    let mut hosts = Vec::new();
    let mut seen = BTreeSet::new();
    let mut except = BTreeSet::new();
    let mut paths = Vec::new();
    let mut candidates = 0usize;
    for line in data.split(|b| *b == b'\n') {
        let entry = if ads { ad_line(line) } else { plain(line) };
        if entry.is_empty() {
            continue;
        }
        let start = entry.as_ptr() as usize - data.as_ptr() as usize;
        let folded = &lower[start..start + entry.len()];
        if let Some(name) = folded.strip_prefix(b"@@||").filter(|_| ads) {
            except.extend(suffixes(name));
        } else if ads && entry.starts_with(b"||") {
            let name = folded[2..].split(|b| *b == b'/').next().unwrap();
            paths.push((name, entry));
        } else {
            candidates += 1;
            if domain(entry) && !protected.contains(folded) && seen.insert(folded) {
                hosts.push(folded);
            }
        }
    }
    // Count each exception only once, regardless of record order.
    hosts.retain(|name| !except.contains(name));
    candidates -= seen.len() - hosts.len();
    if !(100..=220000).contains(&hosts.len()) || hosts.len() * 5 < candidates * 4 {
        return -1;
    }
    let mut accepted = BTreeSet::new();
    for (_, entry) in paths
        .into_iter()
        .filter(|(name, _)| !except.contains(name) && !protected.contains(*name))
        .take(750)
    {
        if accepted.insert(entry) {
            hosts.push(entry);
        }
    }
    let result = hosts.join(&b'\n');
    output(&result) as i32
}

#[no_mangle]
pub extern "C" fn truncated(new_len: u32, old_len: u32, new_count: u32, old_count: u32) -> bool {
    new_len.saturating_mul(2) < old_len || new_count.saturating_mul(2) < old_count
}

// Pack the normalized records into DNR groups in place. A NUL separates
// groups, a newline separates domains. Every literal path needs its own rule.
#[no_mangle]
pub extern "C" fn batches(len: usize, ads: bool) -> bool {
    if len == 0 || len > super::LIMIT {
        return false;
    }
    let data = unsafe { core::slice::from_raw_parts_mut(super::input(), len) };
    let (mut hosts, mut paths, mut start, mut previous_path) = (0, 0, 0, false);
    while start < len {
        let end = start
            + data[start..]
                .iter()
                .position(|c| *c == b'\n')
                .unwrap_or(len - start);
        let line = &data[start..end];
        let path = ads && line.starts_with(b"||");
        let boundary = path || previous_path || hosts % 2000 == 0;
        if path {
            paths += 1;
            if paths > 750 || ad_line(line) != line {
                return false;
            }
        } else {
            hosts += 1;
            if hosts > super::SLOTS || !domain(line) {
                return false;
            }
        }
        if start > 0 && boundary {
            data[start - 1] = 0;
        }
        previous_path = path;
        start = end + 1;
    }
    !data.ends_with(b"\n")
}
