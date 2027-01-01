//! XOR 混淆器微基准：`cargo run --release -p cns-core --example xor_bench`
//!
//! 同进程内对比三种实现在多档口令长度下的吞吐与正确性校验和。

use cns_core::crypto::CuteBiCipher;
use std::time::Instant;

const CHUNK: usize = 32 * 1024;
const ITERS: usize = 2048; // 64 MiB

/// 旧实现（8 字节一循环 + 每 8 字节判断回绕），与 main 分支算法一致。
fn crypt_legacy(table: &[u8], data: &mut [u8], password_sub: usize) -> usize {
    let pass_len = table.len();
    if pass_len == 0 || data.is_empty() {
        return password_sub;
    }
    let mut idx = password_sub % pass_len;
    let head = ((8 - (idx % 8)) % 8).min(data.len());
    for d in &mut data[..head] {
        *d ^= table[idx];
        idx += 1;
        if idx == pass_len {
            idx = 0;
        }
    }
    let mut pos = head;
    while pos + 8 <= data.len() {
        for (d, m) in data[pos..pos + 8].iter_mut().zip(&table[idx..idx + 8]) {
            *d ^= *m;
        }
        idx += 8;
        if idx == pass_len {
            idx = 0;
        }
        pos += 8;
    }
    while pos < data.len() {
        data[pos] ^= table[idx];
        idx += 1;
        if idx == pass_len {
            idx = 0;
        }
        pos += 1;
    }
    idx
}

/// 切片 chunks_exact_mut(64) 纯切片异或写法（供 LLVM 自由向量化成 32B AVX2 / 16B NEON）。
fn crypt_chunks64(table: &[u8], data: &mut [u8], password_sub: usize) -> usize {
    let pass_len = table.len();
    if pass_len == 0 || data.is_empty() {
        return password_sub;
    }
    let mut idx = password_sub % pass_len;
    let mut offset = 0usize;

    // 64 字节周期对齐循环：若 idx 非 0，先逐段推进到回绕边界，再用固定偏移块批处理
    while offset + 64 <= data.len() {
        let remain = pass_len - idx;
        if remain < 64 {
            // 表尾不足 64：先处理到回绕点
            for b in &mut data[offset..offset + remain] {
                *b ^= table[idx];
                idx += 1;
            }
            idx = 0;
            offset += remain;
            continue;
        }
        let t = &table[idx..idx + 64];
        let d = &mut data[offset..offset + 64];
        for i in 0..64 {
            d[i] ^= t[i];
        }
        offset += 64;
        idx = (idx + 64) % pass_len;
    }
    for b in &mut data[offset..] {
        *b ^= table[idx];
        idx += 1;
        if idx == pass_len {
            idx = 0;
        }
    }
    idx
}

fn main() {
    let mut buf_a = vec![0u8; CHUNK];
    for (i, b) in buf_a.iter_mut().enumerate() {
        *b = ((i * 31) ^ (i >> 3)) as u8;
    }
    let mut buf_b = buf_a.clone();
    let mut buf_c = buf_a.clone();

    for key in [
        &b"19940228"[..],
        &b"tstkey"[..],
        &b"0123456789abcde"[..],
        &b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"[..],
    ] {
        // 构造与 CuteBiCipher 相同的展开表用于参考实现对比
        let base: Vec<u8> = key.iter().enumerate().map(|(i, &b)| b | (i as u8)).collect();
        let gcd = |mut a: usize, mut b: usize| {
            while b != 0 {
                (a, b) = (b, a % b);
            }
            a
        };
        let step = 8 / gcd(base.len(), 8);
        let mut repeat = step;
        while base.len() * repeat < 64 {
            repeat += step;
        }
        let mut table = Vec::new();
        for _ in 0..repeat {
            table.extend_from_slice(&base);
        }

        let cipher = CuteBiCipher::new(key);
        let plen = table.len();
        for _ in 0..64 {
            let _ = crypt_legacy(&table, &mut buf_a, 3);
            let _ = crypt_chunks64(&table, &mut buf_b, 3);
            cipher.crypt_in_place(&mut buf_c, 3);
        }
        buf_a.copy_from_slice(&buf_b);
        // 校验三者一致性：以 buf_a 做连续 1024 步参考
        let mut sub_a = 3usize;
        let mut sub_b = 3usize;
        let mut sub_c = 3usize;
        for (i, b) in buf_a.iter_mut().enumerate() {
            let _ = i;
            *b = 0;
        }
        buf_b.fill(0);
        buf_c.fill(0);
        for _ in 0..64 {
            sub_a = crypt_legacy(&table, &mut buf_a, sub_a);
            sub_b = crypt_chunks64(&table, &mut buf_b, sub_b);
            sub_c = cipher.crypt_in_place(&mut buf_c, sub_c);
        }
        assert_eq!(buf_a, buf_c, "CuteBiCipher vs reference mismatch (key len {})", key.len());
        assert_eq!(buf_a, buf_b, "chunks64 vs reference mismatch (key len {})", key.len());
        let _ = plen;

        let mut measure = |label: &str, mut f: &mut dyn FnMut(&mut [u8], usize) -> usize| {
            let mut best_ms = f64::MAX;
            for _ in 0..3 {
                let mut data = vec![0u8; CHUNK];
                let mut sub = 3usize;
                let t0 = Instant::now();
                for _ in 0..ITERS {
                    sub = f(&mut data, sub);
                }
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                if ms < best_ms {
                    best_ms = ms;
                }
            }
            let mbps = (ITERS * CHUNK) as f64 / (best_ms / 1000.0) / 1_000_000.0;
            println!("  {:12}  {:10.1} MB/s  (min of 3)", label, mbps);
        };

        println!("XOR_BENCH key_len={}", key.len());
        measure("legacy-8B", &mut |d, s| crypt_legacy(&table, d, s));
        measure("chunks64", &mut |d, s| crypt_chunks64(&table, d, s));
        measure("current", &mut |d, s| cipher.crypt_in_place(d, s));
    }
}
