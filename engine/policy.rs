//! Fixed numeric reports and rule checks for the background worker.
use super::{bytes, output};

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

// Keep the most recent 100 records. Break timestamp ties in input order.
#[no_mangle]
pub extern "C" fn journal(count: usize, now: f64) -> usize {
    if count > super::LIMIT / 8 {
        return 0;
    }
    let mut rows: Vec<_> = bytes(count * 8)
        .chunks_exact(8)
        .enumerate()
        .filter_map(|(i, b)| {
            let at = f64::from_le_bytes(b.try_into().unwrap());
            (at.is_finite() && at >= now - 604800000.0).then_some((i, at))
        })
        .collect();
    rows.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    let ids: Vec<u8> = rows
        .iter()
        .take(100)
        .flat_map(|(i, _)| (*i as u32).to_le_bytes())
        .collect();
    output(&ids) / 4
}

// Each row contains nine counters, a Rust availability flag and a partial flag.
#[no_mangle]
pub extern "C" fn aggregate(count: usize) -> usize {
    if count > super::LIMIT / 44 {
        return 0;
    }
    let mut sums = [0u32; 11];
    sums[9] = (count != 0) as u32;
    for frame in bytes(count * 44).chunks_exact(44) {
        for (i, b) in frame.chunks_exact(4).enumerate() {
            let v = u32::from_le_bytes(b.try_into().unwrap());
            match i {
                9 => sums[9] &= v,
                10 => sums[10] |= v,
                _ => sums[i] = sums[i].saturating_add(v),
            }
        }
    }
    sums[10] |= (sums[3] as usize >= count) as u32;
    let mut data = [0u8; 44];
    for (field, v) in data.chunks_exact_mut(4).zip(sums) {
        field.copy_from_slice(&v.to_le_bytes());
    }
    output(&data)
}
