//! XOR 混淆器微基准：`cargo run --release -p cns-core --example xor_bench`

use cns_core::crypto::CuteBiCipher;
use std::time::Instant;

fn main() {
    const CHUNK: usize = 32 * 1024;
    const ITERS: usize = 2048; // 2048 * 32 KiB = 64 MiB

    for key in [
        &b"19940228"[..],
        &b"tstkey"[..],
        &b"0123456789abcde"[..],
        &b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"[..],
    ] {
        let cipher = CuteBiCipher::new(key);
        let mut buf = vec![0u8; CHUNK];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) & 0xff) as u8;
        }
        let mut checksum = 0u64;
        let mut sub = 3usize; // 故意从非 8 对齐游标开始
        for _ in 0..64 {
            sub = cipher.crypt_in_place(&mut buf, sub);
        }
        let t0 = Instant::now();
        for _ in 0..ITERS {
            sub = cipher.crypt_in_place(&mut buf, sub);
            checksum = checksum.wrapping_add(buf[0] as u64).wrapping_add(buf[CHUNK - 1] as u64);
        }
        let dt = t0.elapsed().as_secs_f64();
        let mbps = (ITERS * CHUNK) as f64 / dt / (1024.0 * 1024.0);
        println!(
            "key_len={:3}  {:.1} MiB/s   (64 MiB in {:.3} ms, checksum={checksum:#x})",
            key.len(),
            mbps,
            dt * 1000.0
        );
    }
}
