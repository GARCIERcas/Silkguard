//! Rule checks for the background worker.
use super::bytes;

#[no_mangle]
pub extern "C" fn same_entries(len: usize, split: usize, ordered: bool) -> bool {
    let data = bytes(len);
    if split > data.len() {
        return false;
    }
    let (a, b) = data.split_at(split);
    if a == b {
        return true;
    }
    if ordered || a.len() != b.len() {
        return false;
    }
    let mut left: Vec<_> = a.split(|v| *v == 0).collect();
    let mut right: Vec<_> = b.split(|v| *v == 0).collect();
    left.sort_unstable();
    right.sort_unstable();
    left == right
}
