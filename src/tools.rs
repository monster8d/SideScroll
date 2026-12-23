//! Zero-dependency, 100% offline analyst & developer utilities:
//! CIDR calc, SHA-256, Base64, Hex, URL enc/dec, Defang/Refang,
//! JWT offline decoder, JSON beautify/minify, Epoch ↔ UTC/Local clock.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Convert Unix epoch seconds to (year, month, day, hour, min, sec) in UTC (Howard Hinnant algorithm).
pub fn epoch_to_utc(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    (yr, mo as u32, d as u32, h, m, s)
}

pub fn format_utc_clock(epoch_secs: u64) -> String {
    let (_, _, _, h, m, s) = epoch_to_utc(epoch_secs as i64);
    format!("{:02}:{:02}:{:02} UTC", h, m, s)
}

pub fn format_utc_full(epoch_secs: i64) -> String {
    let (y, mo, d, h, m, s) = epoch_to_utc(epoch_secs);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", y, mo, d, h, m, s)
}

pub fn format_local_clock(epoch_secs: u64, tz_offset_secs: i32) -> String {
    let (_, _, _, h, m, s) = epoch_to_utc(epoch_secs as i64 + tz_offset_secs as i64);
    format!("{:02}:{:02}:{:02}", h, m, s)
}

pub fn epoch_convert(input: &str, tz_offset_secs: i32) -> String {
    let t = input.trim();
    if let Ok(mut v) = t.parse::<i64>() {
        if v > 1_000_000_000_000 {
            v /= 1000; // Auto-handle milliseconds
        }
        let utc = format_utc_full(v);
        let (y, mo, d, h, m, s) = epoch_to_utc(v + tz_offset_secs as i64);
        let local = format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} Local", y, mo, d, h, m, s);
        let now = now_unix_secs() as i64;
        let diff = v - now;
        let rel = if diff.abs() < 60 {
            format!("{}s", diff)
        } else if diff.abs() < 3600 {
            format!("{:.1}m", diff as f64 / 60.0)
        } else if diff.abs() < 86400 {
            format!("{:.1}h", diff as f64 / 3600.0)
        } else {
            format!("{:.1}d", diff as f64 / 86400.0)
        };
        format!("{}\n{}\nDelta vs now: {}", utc, local, rel)
    } else {
        format!("Current Unix: {}\n{}", now_unix_secs(), format_utc_full(now_unix_secs() as i64))
    }
}

pub fn cidr_calc(input: &str) -> String {
    let t = input.trim();
    let (ip_str, prefix) = if let Some((a, b)) = t.split_once('/') {
        let p = match b.trim().parse::<u32>() {
            Ok(v) if v <= 32 => v,
            _ => return "Invalid prefix (use 0..32)".to_string(),
        };
        (a.trim(), p)
    } else {
        (t, 24)
    };

    let octets: Vec<u8> = ip_str
        .split('.')
        .filter_map(|p| p.parse::<u8>().ok())
        .collect();
    if octets.len() != 4 {
        return "Format: 192.168.1.0/24".to_string();
    }
    let ip = u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
    let mask = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    let net = ip & mask;
    let bcast = net | !mask;
    let total = 1u64 << (32 - prefix);
    let usable = if prefix >= 31 { total } else { total.saturating_sub(2) };
    let first = if prefix >= 31 { net } else { net + 1 };
    let last = if prefix >= 31 { bcast } else { bcast - 1 };

    let fmt = |v: u32| {
        let b = v.to_be_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    };
    format!(
        "Net:  {}/{}\nMask: {}\nFirst: {}\nLast:  {}\nBcast: {}\nHosts: {} ({} total)",
        fmt(net),
        prefix,
        fmt(mask),
        fmt(first),
        fmt(last),
        fmt(bcast),
        usable,
        total
    )
}

pub fn defang(s: &str) -> String {
    s.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace('.', "[.]")
}

pub fn refang(s: &str) -> String {
    s.replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
        .replace("[.]", ".")
        .replace("(.)", ".")
}

pub fn hex_encode(s: &str) -> String {
    s.as_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<String>()
}

pub fn hex_decode(s: &str) -> String {
    let clean: String = s.chars().filter(|c| !c.is_whitespace() && *c != ':' && *c != '-').collect();
    if clean.len() % 2 != 0 {
        return "Invalid hex length".to_string();
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        match u8::from_str_radix(&clean[i..i + 2], 16) {
            Ok(b) => out.push(b),
            Err(_) => return "Invalid hex characters".to_string(),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn base64_encode(input: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHA[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHA[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| match b {
            b'-' => b'+', // Base64URL support for JWTs
            b'_' => b'/',
            x => x,
        })
        .collect();
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            b'=' => Some(0),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut i = 0;
    while i < clean.len() {
        let c0 = *clean.get(i)?;
        let c1 = *clean.get(i + 1)?;
        let c2 = *clean.get(i + 2).unwrap_or(&b'=');
        let c3 = *clean.get(i + 3).unwrap_or(&b'=');
        let n = (val(c0)? << 18) | (val(c1)? << 12) | (val(c2)? << 6) | val(c3)?;
        out.push(((n >> 16) & 0xFF) as u8);
        if c2 != b'=' {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if c3 != b'=' {
            out.push((n & 0xFF) as u8);
        }
        i += 4;
    }
    Some(out)
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn jwt_decode_offline(token: &str) -> String {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() < 2 {
        return "Paste JWT (header.payload.sig)".to_string();
    }
    let header = base64_decode(parts[0])
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_else(|| "<invalid header>".to_string());
    let payload_raw = base64_decode(parts[1])
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_else(|| "<invalid payload>".to_string());
    let mut exp_note = String::new();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&payload_raw) {
        if let Some(exp) = v.get("exp").and_then(|x| x.as_i64()) {
            let now = now_unix_secs() as i64;
            let left = exp - now;
            exp_note = if left > 0 {
                format!("\nEXP: {} (in {:.1}h)", format_utc_full(exp), left as f64 / 3600.0)
            } else {
                format!("\nEXP: EXPIRED ({})", format_utc_full(exp))
            };
        }
    }
    format!(
        "HEADER:\n{}\nPAYLOAD:\n{}{}",
        json_pretty(&header),
        json_pretty(&payload_raw),
        exp_note
    )
}

pub fn json_pretty(s: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(s.trim()) {
        Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_else(|_| s.to_string()),
        Err(e) => format!("Invalid JSON: {}", e),
    }
}

pub fn json_minify(s: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(s.trim()) {
        Ok(v) => serde_json::to_string(&v).unwrap_or_else(|_| s.to_string()),
        Err(e) => format!("Invalid JSON: {}", e),
    }
}

/// Compact pure-Rust FIPS 180-4 SHA-256 (zero crates!).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

pub fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            other => other,
        })
        .collect()
}

pub fn bin_encode(s: &str) -> String {
    s.as_bytes()
        .iter()
        .map(|b| format!("{:08b}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn bin_decode(s: &str) -> String {
    let mut out = Vec::new();
    for tok in s.split_whitespace() {
        match u8::from_str_radix(tok, 2) {
            Ok(b) => out.push(b),
            Err(_) => return "Invalid binary (space-separated 8-bit)".to_string(),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn dec_encode(s: &str) -> String {
    s.as_bytes()
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn dec_decode(s: &str) -> String {
    let mut out = Vec::new();
    for tok in s.split(|c: char| c.is_whitespace() || c == ',').filter(|t| !t.is_empty()) {
        match tok.parse::<u8>() {
            Ok(b) => out.push(b),
            Err(_) => return "Invalid decimal bytes (0..255)".to_string(),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn unicode_escape(s: &str) -> String {
    s.encode_utf16()
        .map(|u| format!("\\u{:04x}", u))
        .collect::<String>()
}

pub fn unicode_unescape(s: &str) -> String {
    let mut units = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 5 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'u' {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 6]) {
                if let Ok(u) = u16::from_str_radix(hex, 16) {
                    units.push(u);
                    i += 6;
                    continue;
                }
            }
        }
        units.push(bytes[i] as u16);
        i += 1;
    }
    String::from_utf16_lossy(&units)
}

/// Compact pure-Rust FIPS 180-4 SHA-512 (zero crates!).
pub fn sha512_hex(data: &[u8]) -> String {
    const K: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u128).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 128) != 112 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                chunk[i * 8], chunk[i * 8 + 1], chunk[i * 8 + 2], chunk[i * 8 + 3],
                chunk[i * 8 + 4], chunk[i * 8 + 5], chunk[i * 8 + 6], chunk[i * 8 + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(temp1);
            d = c; c = b; b = a; a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(128);
    for w in h {
        out.push_str(&format!("{:016x}", w));
    }
    out
}

/// Pure-Rust on-demand DNS A / PTR lookup via UDP (no crates, no subprocesses).
pub fn dns_lookup_simple(query: &str) -> String {
    let t = query.trim();
    if t.is_empty() {
        return "Enter domain or IPv4".to_string();
    }
    let octets: Vec<u8> = t.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    let (qname, qtype): (String, u16) = if octets.len() == 4 {
        (format!("{}.{}.{}.{}.in-addr.arpa", octets[3], octets[2], octets[1], octets[0]), 12)
    } else {
        (t.to_string(), 1)
    };
    let mut pkt = vec![0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    for label in qname.split('.').filter(|l| !l.is_empty()) {
        pkt.push(label.len().min(63) as u8);
        pkt.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());

    let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") else {
        return "UDP bind failed".to_string();
    };
    let _ = sock.set_read_timeout(Some(std::time::Duration::from_millis(1200)));
    if sock.send_to(&pkt, "1.1.1.1:53").is_err() {
        return "Send failed".to_string();
    }
    let mut buf = [0u8; 512];
    let Ok((n, _)) = sock.recv_from(&mut buf) else {
        return "Timeout".to_string();
    };
    if n < 12 {
        return "Short reply".to_string();
    }
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if ancount == 0 {
        return format!("No {} record found", if qtype == 12 { "PTR" } else { "A" });
    }
    // Skip question section
    let mut pos = 12;
    while pos < n && buf[pos] != 0 {
        if (buf[pos] & 0xC0) == 0xC0 { pos += 2; break; }
        pos += 1 + buf[pos] as usize;
    }
    if pos < n && buf[pos] == 0 { pos += 1; }
    pos += 4;

    let mut answers = Vec::new();
    for _ in 0..ancount.min(8) {
        if pos >= n { break; }
        if (buf[pos] & 0xC0) == 0xC0 { pos += 2; } else {
            while pos < n && buf[pos] != 0 { pos += 1 + buf[pos] as usize; }
            pos += 1;
        }
        if pos + 10 > n { break; }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > n { break; }
        if rtype == 1 && rdlen == 4 {
            answers.push(format!("A {}.{}.{}.{}", buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]));
        } else if rtype == 12 {
            let mut p = pos;
            let mut name_parts = Vec::new();
            let mut jumps = 0;
            while p < n && buf[p] != 0 && jumps < 12 {
                if (buf[p] & 0xC0) == 0xC0 {
                    if p + 1 >= n { break; }
                    p = (((buf[p] & 0x3F) as usize) << 8) | buf[p + 1] as usize;
                    jumps += 1;
                } else {
                    let l = buf[p] as usize;
                    if p + 1 + l > n { break; }
                    name_parts.push(String::from_utf8_lossy(&buf[p + 1..p + 1 + l]).into_owned());
                    p += 1 + l;
                }
            }
            answers.push(format!("PTR {}", name_parts.join(".")));
        }
        pos += rdlen;
    }
    if answers.is_empty() {
        format!("{} record(s) (non-A/PTR)", ancount)
    } else {
        answers.join("\n")
    }
}
