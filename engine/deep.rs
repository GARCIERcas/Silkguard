//! Import-free WebAssembly analyzer. Build with tools/build-wasm.ps1.
#![no_std]
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! { core::arch::wasm32::unreachable() }

const CAPACITY: usize = 524288;
static mut INPUT: [u8; CAPACITY] = [0; CAPACITY];

#[no_mangle]
pub extern "C" fn input() -> *mut u8 { core::ptr::addr_of_mut!(INPUT).cast() }

#[no_mangle]
pub extern "C" fn capacity() -> usize { CAPACITY }

const ENCODED: u32 = 1;
const MINING: u32 = 2;
const CAPTURE: u32 = 4;
const CLIPBOARD: u32 = 8;
const KEY_CAPTURE: u32 = 16;
const WALLET: u32 = 32;

#[derive(Default)]
struct Signals {
    decode: bool, execute: bool, miner: bool, start: bool, pool: bool, wasm: bool,
    extended_form: bool, secret: bool, value: bool, transmit: bool, webhook: bool, clipboard: bool,
    command: bool, challenge: bool, keys: bool, listener: bool, wallet: bool,
}

impl Signals {
    fn observe(&mut self, word: &[u8]) {
        self.extended_form |= matches!(word, b"passwd" | b"cvv" | b"formdata");
        match word {
            b"atob" | b"fromcharcode" | b"unescape" => self.decode = true,
            b"eval" => self.execute = true,
            b"coinhive" | b"cryptoloot" | b"coinimp" => self.miner = true,
            b"start" => self.start = true,
            b"stratum" => self.pool = true,
            b"webassembly" => self.wasm = true,
            b"password" | b"passwd" | b"cvv" => self.secret = true,
            b"value" | b"formdata" => self.value = true,
            b"fetch" | b"sendbeacon" | b"xmlhttprequest" => self.transmit = true,
            b"writetext" | b"execcommand" => self.clipboard = true,
            b"powershell" | b"mshta" | b"wscript" => self.command = true,
            b"captcha" | b"recaptcha" | b"verification" => self.challenge = true,
            b"keydown" | b"keypress" | b"keyup" => self.keys = true,
            b"addeventlistener" => self.listener = true,
            b"mnemonic" | b"seedphrase" | b"privatekey" => self.wallet = true,
            _ => {}
        }
    }

    fn verdict(&self, decoded: bool) -> u32 {
        let mut flags = 0;
        if self.decode && self.execute { flags |= ENCODED; }
        if (decoded && self.miner && self.start) || (self.pool && self.wasm) { flags |= MINING; }
        if decoded && self.command && self.clipboard && self.challenge { flags |= CLIPBOARD; }
        if self.transmit && self.webhook {
            if self.secret && self.value && (decoded || self.extended_form) { flags |= CAPTURE; }
            if self.keys && self.listener { flags |= KEY_CAPTURE; }
            if self.wallet && self.value { flags |= WALLET; }
        }
        flags
    }
}

// Decode at most 4 KiB from a literal atob argument, once. Never execute it.
fn decode_literal(tail: &[u8], output: &mut [u8]) -> usize {
    let mut it = tail.iter().copied().filter(|c| !c.is_ascii_whitespace());
    if it.next() != Some(b'(') || !matches!(it.next(), Some(b'\'' | b'"' | 96)) { return 0; }
    let (mut count, mut buf, mut bits) = (0, 0u32, 0);
    for c in it {
        let digit = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => break,
        };
        buf = (buf << 6) | digit as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output[count] = (buf >> bits) as u8;
            count += 1;
            if count == output.len() { break; }
        }
    }
    count
}

fn analyze(code: &[u8], decode: bool) -> u32 {
    let mut signals = Signals::default();
    let mut flags = 0;
    let mut i = 0;
    let mut token = [0u8; 32];
    let mut decoded = [0u8; 4096];
    while i < code.len() {
        let start = i;
        while i < code.len() && (code[i].is_ascii_alphanumeric() || matches!(code[i], b'_' | b'$')) {
            i += 1;
        }
        let len = i - start;
        if len == 0 { i += 1; continue; }
        if len > token.len() { continue; }
        let word = &mut token[..len];
        word.copy_from_slice(&code[start..i]);
        word.make_ascii_lowercase();
        let word: &[u8] = word;
        signals.observe(word);
        if matches!(word, b"api" | b"discord" | b"discordapp") {
            let tail = &code[start..];
            signals.webhook |= tail.starts_with(b"api.telegram.org/bot") ||
                tail.starts_with(b"discord.com/api/webhooks/") ||
                tail.starts_with(b"discordapp.com/api/webhooks/");
        }
        if decode && word == b"atob" {
            let n = decode_literal(&code[i..], &mut decoded);
            if n > 0 { flags |= analyze(&decoded[..n], false); }
        }
    }
    // Direct provider calls and clipboard commands belong to classifier.js.
    // Deep scanning adds decoded payloads and signals absent from the fast checks.
    flags | signals.verdict(!decode)
}

#[no_mangle]
pub extern "C" fn scan(length: usize) -> u32 {
    if length > CAPACITY { return 0; }
    // A single-threaded module with no imports cannot reenter during this call.
    let bytes = unsafe { core::slice::from_raw_parts(input(), length) };
    let mut flags = 0;
    // Overlap windows to avoid correlating unrelated modules in large bundles.
    for start in (0..length).step_by(4096) {
        flags |= analyze(&bytes[start..length.min(start + 8192)], true);
        if start + 8192 >= length { break; }
    }
    flags
}
