// SAST-lite fixture: risky patterns, all on purpose (training code).
// The scanner must flag these as advisory findings.

pub fn build_query(id: &str) -> String {
    format!("SELECT * FROM users WHERE id = '{id}'")
}

pub fn read_ptr(p: *const u8) -> u8 {
    unsafe { *p }
}

pub fn widen(x: u32) -> f32 {
    unsafe { std::mem::transmute::<u32, f32>(x) }
}
