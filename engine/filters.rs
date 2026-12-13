//! Synchronous feed and download checks. All offsets are bounded by the input buffer.
#![no_std]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }

const LIMIT: usize = 4_500_000;
static mut INPUT: [u8; LIMIT] = [0; LIMIT];

#[no_mangle]
pub extern "C" fn input() -> *mut u8 { core::ptr::addr_of_mut!(INPUT).cast() }

#[no_mangle]
pub extern "C" fn capacity() -> usize { LIMIT }

// The module is single threaded and has no imports. Code in an export cannot reenter.
fn bytes(len: usize) -> &'static [u8] {
    if len > LIMIT { return &[]; }
    unsafe { core::slice::from_raw_parts(input(), len) }
}

fn host_char(c: u8) -> bool { c.is_ascii_alphanumeric() || c == b'-' || c == b'.' }

fn domain(host: &[u8]) -> bool {
    if host.len() > 253 || !host.contains(&b'.') { return false; }
    let mut labels = host.rsplit(|c| *c == b'.');
    let tld = labels.next().unwrap_or_default();
    if !(2..=63).contains(&tld.len()) { return false; }
    if !tld.iter().all(u8::is_ascii_alphabetic) &&
        !(tld.starts_with(b"xn--") && tld.len() >= 6 && tld.iter().all(|c| host_char(*c))) {
        return false;
    }
    labels.all(|label| !label.is_empty() && label.len() <= 63 &&
        label[0] != b'-' && label[label.len()-1] != b'-' && label.iter().all(|c| host_char(*c)))
}

fn plain(line: &[u8]) -> &[u8] {
    let line = line.split(|c| *c == b'#').next().unwrap_or_default().trim_ascii();
    for prefix in [b"0.0.0.0".as_slice(), b"127.0.0.1"] {
        if let Some(rest) = line.strip_prefix(prefix) {
            if rest.first().is_some_and(u8::is_ascii_whitespace) { return rest.trim_ascii_start(); }
        }
    }
    line
}

// Keep just literal hosts, host exceptions and a bounded subset of literal paths.
// No executable rules, redirects or regular expressions may enter the output.
fn ad_line(line: &[u8]) -> &[u8] {
    if let Some(rest) = line.strip_prefix(b"@@||") {
        let n = rest.iter().take_while(|c| host_char(**c)).count();
        return if (1..=253).contains(&n) { &line[..4+n] } else { &[] };
    }
    if !line.starts_with(b"||") { return &[]; }
    let line = line.strip_suffix(b"$third-party").unwrap_or(line);
    let rest = &line[2..];
    let body = rest.strip_suffix(b"^").unwrap_or(rest);
    if let Some(at) = body.iter().position(|c| *c == b'/') {
        let tail = &body[at+1..];
        if (4..=160).contains(&tail.len()) && domain(&body[..at]) &&
            tail.iter().all(|c| host_char(*c) || matches!(*c, b'_' | b'/')) { return line; }
    } else if body.len() < rest.len() && body.iter().all(|c| host_char(*c)) {
        return body;
    }
    &[]
}

// Output always fits: at most one shortened record per input line.
// Return output length in the low word and candidate count in the high word.
#[no_mangle]
pub extern "C" fn parse(len: usize, ads: bool) -> u64 {
    if len > LIMIT { return 0; }
    let data = unsafe { core::slice::from_raw_parts_mut(input(), len) };
    let (mut start, mut out, mut count) = (0, 0, 0u64);
    while start < len {
        let end = start + data[start..].iter().position(|c| *c == b'\n').unwrap_or(len-start);
        let line = &data[start..end];
        let entry = if ads { ad_line(line) } else { plain(line) };
        if !entry.is_empty() {
            count += 1;
            let path = ads && (entry.starts_with(b"@@||") || entry.starts_with(b"||"));
            if path || domain(entry) {
                let offset = entry.as_ptr() as usize - data.as_ptr() as usize;
                let n = entry.len();
                if out > 0 { data[out] = b'\n'; out += 1; }
                data.copy_within(offset..offset+n, out);
                if !path { data[out..out+n].make_ascii_lowercase(); }
                out += n;
            }
        }
        start = end + 1;
    }
    (count << 32) | out as u64
}

#[no_mangle]
pub extern "C" fn acceptable(unique: u32, candidates: u32) -> bool {
    (100..=220000).contains(&unique) && unique as u64 * 5 >= candidates as u64 * 4
}

#[no_mangle]
pub extern "C" fn row_count(len: usize) -> u32 {
    if len == 0 || len > LIMIT { return 0; }
    1 + bytes(len).iter().filter(|c| **c == b'\n').count() as u32
}

// Each immutable security feed gets a separate instance. Store its ASCII
// bytes once and sort offsets, with no hash collisions or string allocations.
const SLOTS: usize = 220_000;
static mut ROWS: [u32; SLOTS] = [0; SLOTS];
static mut QUERY: [u8; 253] = [0; 253];

#[no_mangle]
pub extern "C" fn query() -> *mut u8 { core::ptr::addr_of_mut!(QUERY).cast() }

fn key(data: &[u8], packed: u32) -> &[u8] {
    let start = (packed >> 8) as usize;
    &data[start..start + (packed & 255) as usize]
}

#[no_mangle]
pub extern "C" fn build_index(len: usize) -> usize {
    let data = bytes(len);
    let rows = unsafe { &mut *core::ptr::addr_of_mut!(ROWS) };
    let mut start = 0;
    let mut n = 0;
    for host in data.split(|c| *c == b'\n') {
        if n == SLOTS || !domain(host) { return 0; }
        rows[n] = ((start as u32) << 8) | host.len() as u32;
        n += 1;
        start += host.len() + 1;
    }
    rows[..n].sort_unstable_by(|a, b| key(data, *a).cmp(key(data, *b)));
    n
}

#[no_mangle]
pub extern "C" fn lookup(count: usize, len: usize, subdomains: bool) -> bool {
    if count > SLOTS || len > 253 || len == 0 { return false; }
    let rows = unsafe { &*core::ptr::addr_of!(ROWS) };
    let data = bytes(LIMIT);
    let mut host = unsafe { core::slice::from_raw_parts(query(), len) };
    while let Some(dot) = host.iter().position(|c| *c == b'.') {
        if rows[..count].binary_search_by(|row| key(data, *row).cmp(host)).is_ok() { return true; }
        if !subdomains { return false; }
        host = &host[dot+1..];
    }
    false
}

fn trim_separator(c: &u8) -> bool { *c == b'.' || c.is_ascii_whitespace() }
fn trim_end(mut name: &[u8]) -> &[u8] {
    while name.last().is_some_and(trim_separator) { name = &name[..name.len()-1]; }
    name
}

fn extension(name: &[u8]) -> (&[u8], &[u8]) {
    match name.iter().rposition(|c| *c == b'.') {
        Some(i) => (&name[..i], &name[i+1..]),
        None => (name, &[]),
    }
}

fn document(ext: &[u8]) -> bool {
    matches!(ext, b"pdf"|b"jpg"|b"jpeg"|b"png"|b"gif"|b"txt"|b"doc"|b"docx"|
                  b"xls"|b"xlsx"|b"ppt"|b"pptx"|b"mp3"|b"mp4")
}

// 1 = disguised executable, 2 = document named like a harmless media file.
#[no_mangle]
pub extern "C" fn filename(len: usize, bidi: bool) -> u32 {
    let (mut stem, ext) = extension(trim_end(bytes(len)));
    if document(ext) { return 2; }
    if !matches!(ext, b"exe"|b"scr"|b"com"|b"bat"|b"cmd"|b"msi"|b"msp"|b"msix"|b"msixbundle"|
        b"appx"|b"appxbundle"|b"appinstaller"|b"iso"|b"img"|b"dmg"|b"pkg"|b"chm"|b"scf"|b"sct"|
        b"ws"|b"ps1"|b"vbs"|b"vbe"|b"wsf"|b"wsh"|b"hta"|b"lnk"|b"jar"|b"js"|b"jse"|b"pif"|
        b"cpl"|b"reg"|b"apk"|b"appimage"|b"desktop"|b"sh"|b"url"|b"library-ms"|b"search-ms"|
        b"dll"|b"xll"|b"msc"|b"gadget"|b"inf"|b"application") { return 0; }
    if bidi { return 1; }
    stem = trim_end(stem);
    if let Some(before) = stem.strip_suffix(b")") {
        if let Some(i) = before.iter().rposition(|c| *c == b'(') {
            let digits = &before[i+1..];
            if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) { stem = trim_end(&before[..i]); }
        }
    }
    let (_, prev) = extension(stem);
    (document(prev) || matches!(prev, b"docm"|b"xlsm"|b"pptm"|b"rtf"|b"odt"|b"ods"|b"odp"|
        b"csv"|b"webp"|b"svg"|b"heic"|b"avi"|b"mov"|b"mkv"|b"wav"|b"zip"|b"rar"|b"7z"|b"gz"|
        b"tar"|b"bz2")) as u32
}

#[no_mangle]
pub extern "C" fn executable_mime(len: usize) -> bool {
    matches!(bytes(len), b"application/x-msdownload"|b"application/x-dosexec"|
        b"application/x-msdos-program"|b"application/vnd.microsoft.portable-executable"|
        b"application/x-ms-installer")
}

#[no_mangle]
pub extern "C" fn dangerous(len: usize) -> bool {
    matches!(bytes(len), b"url"|b"content"|b"host"|b"unwanted"|b"dangerousUrl"|
        b"dangerousContent"|b"dangerousHost"|b"potentiallyUnwanted"|b"sensitiveContentBlock"|
        b"accountCompromise"|b"deepScannedOpenedDangerous")
}
