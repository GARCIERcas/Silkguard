//! Synchronous, import-free checks shared by the isolated and MAIN worlds.
//! No DOM references, network calls or persistent state.
#![no_std]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

const LIMIT: usize = 524288;
static mut INPUT: [u8; LIMIT] = [0; LIMIT];
#[no_mangle]
pub extern "C" fn input() -> *mut u8 {
    core::ptr::addr_of_mut!(INPUT).cast()
}
#[no_mangle]
pub extern "C" fn capacity() -> usize {
    LIMIT
}

fn text(len: usize) -> &'static str {
    if len > LIMIT {
        return "";
    }
    // No imports or threads, so the input cannot change during a call.
    let bytes = unsafe { core::slice::from_raw_parts(input(), len) };
    core::str::from_utf8(bytes).unwrap_or("")
}
fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
fn trim(s: &str) -> &str {
    s.trim_start_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}
fn prefix<'a>(s: &'a str, token: &str) -> Option<&'a str> {
    s.get(..token.len())
        .filter(|p| p.eq_ignore_ascii_case(token))
        .map(|_| &s[token.len()..])
}
fn any(s: &str, names: &[&str]) -> bool {
    names.iter().any(|name| prefix(s, name).is_some())
}
fn complete(s: &str, names: &[&str]) -> bool {
    names.iter().any(|name| {
        prefix(s, name).is_some_and(|tail| !tail.as_bytes().first().is_some_and(|b| word(*b)))
    })
}
fn call(s: &str, name: &str) -> bool {
    prefix(s, name).is_some_and(|tail| trim(tail).starts_with('('))
}
fn method(s: &str, object: &str, names: &[&str]) -> bool {
    prefix(s, object)
        .and_then(|v| trim(v).strip_prefix('.'))
        .is_some_and(|v| names.iter().any(|name| call(trim(v), name)))
}

#[no_mangle]
pub extern "C" fn classify(len: usize) -> u32 {
    let code = text(len);
    let (mut miner, mut start, mut copy, mut command, mut challenge) =
        (false, false, false, false, false);
    let (mut field, mut value, mut transmit, mut endpoint, mut encoded) =
        (false, false, false, false, false);
    for (i, c) in code.char_indices() {
        let s = &code[i..];
        let boundary = i == 0 || !word(code.as_bytes()[i - 1]);
        // Keep case sensitivity of JS properties, but fold provider names.
        match c.to_ascii_lowercase() {
            '.' => {
                start |= call(s, ".start");
                value |= s
                    .strip_prefix(".value")
                    .is_some_and(|tail| !tail.as_bytes().first().is_some_and(|b| word(*b)));
            }
            'c' => {
                if boundary {
                    miner |= ["coinhive", "cryptoloot", "coinimp"]
                        .iter()
                        .any(|name| method(s, name, &["anonymous", "user", "client"]));
                }
                copy |= method(s, "clipboard", &["writetext"]);
                challenge |= any(s, &["captcha"]);
            }
            'h' | 'v' => challenge |= any(s, &["human verification", "verify you"]),
            'н' | 'Н' => challenge |= starts_folded(s, "не робот"),
            'a' | 'd' => {
                endpoint |= any(
                    s,
                    &[
                        "api.telegram.org/bot",
                        "discord.com/api/webhooks/",
                        "discordapp.com/api/webhooks/",
                    ],
                )
            }
            _ => (),
        }
        if !boundary {
            continue;
        }
        match c.to_ascii_lowercase() {
            'p' | 'm' | 'w' => command |= complete(s, &["powershell", "mshta", "wscript"]),
            'e' => {
                if let Some(tail) = s
                    .strip_prefix("eval")
                    .and_then(|v| trim(v).strip_prefix('('))
                {
                    let v = trim(tail);
                    encoded |= v
                        .strip_prefix("window.")
                        .unwrap_or(v)
                        .strip_prefix("atob")
                        .is_some_and(|r| trim(r).starts_with('('));
                }
            }
            _ => (),
        }
        if matches!(c, 'p' | 'P' | 'c' | 'C') {
            field |= complete(s, &["password", "current-password", "cc-number"]);
        }
        if matches!(c, 'f' | 's' | 'X') {
            transmit |= ["fetch", "sendBeacon", "XMLHttpRequest"]
                .iter()
                .any(|name| {
                    s.strip_prefix(name)
                        .is_some_and(|v| trim(v).starts_with('('))
                });
        }
        if miner && start {
            return 1;
        }
    }
    if miner && start {
        1
    } else if copy && command && challenge {
        2
    } else if field && value && transmit && endpoint {
        3
    } else if encoded {
        4
    } else {
        0
    }
}

fn starts_folded(s: &str, pattern: &str) -> bool {
    let mut chars = s.chars();
    pattern.chars().all(|c| {
        chars
            .next()
            .is_some_and(|v| v.to_lowercase().next() == Some(c))
    })
}

// JS extracts the bounded window around the keyboard sequence and normalizes it.
#[no_mangle]
pub extern "C" fn challenge(len: usize) -> bool {
    let s = text(len);
    s.contains("captcha")
        || s.contains("не робот")
        || s.contains("вы человек")
        || s.contains("вы — человек")
        || s.contains("human verification")
        || s.contains("security check")
        || s.contains("проверка безопасности")
        || s.contains("проверку безопасности")
        || ["капча", "капчу", "капчи"].iter().any(|v| s.contains(v))
        || s.match_indices("verify ").any(|(i, _)| {
            let tail = &s[i + 7..];
            let Some(rest) = tail
                .strip_prefix("that ")
                .unwrap_or(tail)
                .strip_prefix("you")
            else {
                return false;
            };
            rest.strip_prefix(" are")
                .or_else(|| rest.strip_prefix("'re"))
                .is_some_and(|tail| tail.starts_with(" human") || tail.starts_with(" a human"))
        })
}

// Only protocol flags and metadata cross the boundary, never field values.
#[no_mangle]
pub extern "C" fn form(
    http: bool,
    https: bool,
    secure_page: bool,
    credentials: bool,
    local_secure: bool,
    cross_origin: bool,
    named_get: bool,
) -> u32 {
    if (!http && !https) || (http && secure_page) || credentials {
        return 8;
    }
    ((http && !(local_secure && !cross_origin)) as u32)
        | ((cross_origin as u32) << 1)
        | ((named_get as u32) << 2)
}

#[no_mangle]
pub extern "C" fn form_risks(https: bool, page_http: bool, external: bool) -> u32 {
    ((!https || page_http) as u32) | ((external as u32) << 1)
}
