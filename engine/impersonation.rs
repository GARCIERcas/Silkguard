use super::{bytes, output};
use std::collections::BTreeSet;
use std::sync::OnceLock;

const BRANDS: &[&str] = &[
    "google.com",
    "gmail.com",
    "microsoft.com",
    "microsoftonline.com",
    "live.com",
    "outlook.com",
    "apple.com",
    "icloud.com",
    "paypal.com",
    "github.com",
    "telegram.org",
    "whatsapp.com",
    "discord.com",
    "steamcommunity.com",
    "yandex.ru",
    "mail.ru",
    "gosuslugi.ru",
    "sberbank.ru",
    "tbank.ru",
    "ozon.ru",
];
const LOGINS: &[&str] = &[
    "accounts.google.com",
    "login.microsoftonline.com",
    "login.live.com",
    "appleid.apple.com",
    "account.apple.com",
    "id.vk.com",
    "passport.yandex.ru",
    "id.yandex.ru",
    "esia.gosuslugi.ru",
    "online.sberbank.ru",
];

static VARIANTS: OnceLock<BTreeSet<String>> = OnceLock::new();

fn variants(domain: &str, start: usize, remaining: u8, out: &mut String) {
    for (i, c) in domain.char_indices().skip_while(|(i, _)| *i < start) {
        let replacements = match c {
            '.' => break,
            'a' => "а",
            'c' => "с",
            'e' => "е",
            'i' => "і",
            'j' => "ј",
            'k' => "к",
            'o' => "о0",
            'p' => "р",
            's' => "ѕ",
            'x' => "х",
            'y' => "у",
            _ => continue,
        };
        for replacement in replacements.chars() {
            let mut next = domain.to_owned();
            next.replace_range(i..i + 1, replacement.encode_utf8(&mut [0; 4]));
            out.push_str(&next);
            out.push('\n');
            if remaining > 1 {
                variants(&next, i + replacement.len_utf8(), remaining - 1, out);
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn login_variants() -> usize {
    let mut names = String::new();
    for brand in BRANDS {
        variants(brand, 0, 2, &mut names);
    }
    output(names.trim_end().as_bytes())
}

#[no_mangle]
pub extern "C" fn login_patterns() -> usize {
    // Limit each RE2 expression to four login hosts.
    let patterns: Vec<_> = LOGINS
        .chunks(4)
        .map(|hosts| {
            let names = hosts.join("|").replace('.', "[.]");
            format!("^https?://([a-z0-9_-]+[.])*({names})[.][a-z0-9-]+[.][a-z0-9-]+")
        })
        .collect();
    output(patterns.join("\n").as_bytes())
}

#[no_mangle]
pub extern "C" fn set_variants(len: usize) -> bool {
    let Ok(data) = std::str::from_utf8(bytes(len)) else {
        return false;
    };
    !data.is_empty()
        && VARIANTS
            .set(data.lines().map(str::to_owned).collect())
            .is_ok()
}

fn label(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

#[no_mangle]
pub extern "C" fn impersonates(len: usize) -> bool {
    let Ok(mut host) = std::str::from_utf8(bytes(len)) else {
        return false;
    };
    let mut parts = host.rsplitn(3, '.');
    if let (Some(tld), Some(name)) = (parts.next(), parts.next()) {
        let key = &host[host.len() - tld.len() - name.len() - 1..];
        if VARIANTS.get().is_some_and(|v| v.contains(key)) {
            return true;
        }
    }
    // Match complete labels only, with at least two more labels after the login.
    while let Some((head, rest)) = host.split_once('.') {
        for login in LOGINS {
            if let Some(tail) = host.strip_prefix(login).and_then(|s| s.strip_prefix('.')) {
                if let Some((a, b)) = tail.split_once('.') {
                    if label(a)
                        && b.as_bytes()
                            .first()
                            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'-')
                    {
                        return true;
                    }
                }
            }
        }
        if head.is_empty()
            || !head
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            break;
        }
        host = rest;
    }
    false
}
