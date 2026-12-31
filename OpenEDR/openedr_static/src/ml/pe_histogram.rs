//! PE content histogram features appended to the v2 vector.
pub const BINS: usize = 256;
pub const LEN: usize = BINS * 2;
const WINDOW: usize = 2048;

/// Feature names in `histogram` order: byte frequencies, then joint
/// entropy-band/high-nibble frequencies.
pub fn names() -> Vec<String> {
    let mut names = Vec::with_capacity(LEN);
    names.extend((0..BINS).map(|i| format!("shell_hist_byte_{i:03}")));
    names.extend((0..BINS).map(|i| format!("shell_hist_ent_{i:03}")));
    names
}

/// Normalized byte frequencies followed by a joint distribution of local byte
/// entropy (16 half-bit bins) and high nibble. Weight partial windows by length.
pub fn histogram(data: &[u8]) -> [f32; BINS * 2] {
    let mut out = [0.0; BINS * 2];
    if data.is_empty() {
        return out;
    }
    let mut counts = [0u64; BINS * 2];
    for window in data.chunks(WINDOW) {
        let mut freq = [0u16; BINS];
        for &b in window {
            freq[b as usize] += 1;
        }
        let mut entropy = 0.0;
        let mut high = [0u64; 16];
        for (b, &n) in freq.iter().enumerate() {
            if n != 0 {
                counts[b] += u64::from(n);
                high[b >> 4] += u64::from(n);
                let p = f64::from(n) / window.len() as f64;
                entropy -= p * p.log2();
            }
        }
        let offset = BINS + 16 * ((entropy * 2.0) as usize).min(15);
        for (i, n) in high.iter().enumerate() {
            counts[offset + i] += n;
        }
    }
    for (value, n) in out.iter_mut().zip(counts) {
        *value = n as f32 / data.len() as f32;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniform_window_and_partial_constant_tail() {
        assert_eq!(histogram(&[]), [0.; 512]);
        let mut data: Vec<u8> = (0..=255).cycle().take(WINDOW).collect();
        data.extend([0xff; 512]);
        let h = histogram(&data);
        assert_eq!(h[255], 520. / 2560.);
        assert_eq!(h[256 + 15], 0.2);
        assert_eq!(&h[496..], &[0.05; 16]);
        for block in h.chunks(256) {
            assert!((block.iter().sum::<f32>() - 1.).abs() < 1e-5);
        }
    }
}
