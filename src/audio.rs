use crate::config::SoundPack;
use std::f32::consts::TAU;

#[cfg(windows)]
mod win_audio {
    pub const SND_ASYNC: u32 = 0x0001;
    pub const SND_NODEFAULT: u32 = 0x0002;
    pub const SND_MEMORY: u32 = 0x0004;

    #[link(name = "winmm")]
    extern "system" {
        pub fn PlaySoundW(psz_sound: *const u8, hmod: isize, fdw_sound: u32) -> i32;
    }
}

/// Pre-synthesized in-memory WAV sound engine (zero external audio dependencies).
pub struct SoundEngine {
    tick_cyber: Vec<u8>,
    tick_mech: Vec<u8>,
    tick_soft: Vec<u8>,
    pop_open: Vec<u8>,
    copy_ok: Vec<u8>,
    last_volume_pct: i32,
}

impl SoundEngine {
    pub fn new(volume: f32) -> Self {
        let mut engine = Self {
            tick_cyber: Vec::new(),
            tick_mech: Vec::new(),
            tick_soft: Vec::new(),
            pop_open: Vec::new(),
            copy_ok: Vec::new(),
            last_volume_pct: -1,
        };
        engine.rebuild(volume);
        engine
    }

    pub fn ensure_volume(&mut self, volume: f32) {
        let pct = (volume.clamp(0.0, 1.0) * 100.0).round() as i32;
        if (pct - self.last_volume_pct).abs() >= 2 {
            self.rebuild(volume);
        }
    }

    fn rebuild(&mut self, volume: f32) {
        let v = volume.clamp(0.0, 1.0);
        self.last_volume_pct = (v * 100.0).round() as i32;
        self.tick_cyber = build_cyber_tick(v);
        self.tick_mech = build_mech_ratchet(v);
        self.tick_soft = build_soft_click(v);
        self.pop_open = build_pop_open(v);
        self.copy_ok = build_copy_chime(v);
    }

    pub fn play_scroll_tick(&mut self, enabled: bool, pack: SoundPack, volume: f32) {
        if !enabled || volume <= 0.01 {
            return;
        }
        self.ensure_volume(volume);
        let bytes = match pack {
            SoundPack::CyberTick => &self.tick_cyber,
            SoundPack::MechRatchet => &self.tick_mech,
            SoundPack::SoftClick => &self.tick_soft,
        };
        play_wav_bytes(bytes);
    }

    pub fn play_pop_open(&mut self, enabled: bool, volume: f32) {
        if !enabled || volume <= 0.01 {
            return;
        }
        self.ensure_volume(volume);
        play_wav_bytes(&self.pop_open);
    }

    pub fn play_copy(&mut self, enabled: bool, volume: f32) {
        if !enabled || volume <= 0.01 {
            return;
        }
        self.ensure_volume(volume);
        play_wav_bytes(&self.copy_ok);
    }
}

#[cfg(windows)]
fn play_wav_bytes(data: &[u8]) {
    if data.len() < 44 {
        return;
    }
    unsafe {
        win_audio::PlaySoundW(
            data.as_ptr(),
            0,
            win_audio::SND_MEMORY | win_audio::SND_ASYNC | win_audio::SND_NODEFAULT,
        );
    }
}

#[cfg(not(windows))]
fn play_wav_bytes(_data: &[u8]) {}

fn encode_wav_i16_mono(sample_rate: u32, samples: &[i16]) -> Vec<u8> {
    let data_bytes = (samples.len() * 2) as u32;
    let file_size = 36 + data_bytes;
    let mut out = Vec::with_capacity(44 + data_bytes as usize);

    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes()); // PCM chunk size
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM format
    out.extend_from_slice(&1u16.to_le_bytes()); // Mono
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&(sample_rate * 2).to_le_bytes()); // Byte rate
    out.extend_from_slice(&2u16.to_le_bytes()); // Block align
    out.extend_from_slice(&16u16.to_le_bytes()); // Bits per sample
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for s in samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

/// Crisp futuristic glass/detent tick with slight harmonic shimmer.
fn build_cyber_tick(vol: f32) -> Vec<u8> {
    let sr = 44_100u32;
    let n = (sr as f32 * 0.036) as usize;
    let mut samples = Vec::with_capacity(n);
    for i in 0..n {
        let t = i as f32 / sr as f32;
        let env = (-t * 145.0).exp() * (t * 2200.0).min(1.0);
        let freq = 1950.0 - 950.0 * (t / 0.036);
        let s1 = (TAU * freq * t).sin();
        let s2 = (TAU * (freq * 2.18) * t).sin() * 0.35;
        let transient = (TAU * 3800.0 * t).sin() * (-t * 580.0).exp() * 0.4;
        let val = ((s1 + s2 + transient) * env * vol * 0.55).clamp(-1.0, 1.0);
        samples.push((val * 32767.0) as i16);
    }
    encode_wav_i16_mono(sr, &samples)
}

/// Heavy machined rotary dial ratchet click.
fn build_mech_ratchet(vol: f32) -> Vec<u8> {
    let sr = 44_100u32;
    let n = (sr as f32 * 0.028) as usize;
    let mut samples = Vec::with_capacity(n);
    let mut lfsr: u32 = 0xACE1_u32;
    for i in 0..n {
        let t = i as f32 / sr as f32;
        // Short deterministic noise burst for crisp mechanical detent
        lfsr ^= lfsr << 13;
        lfsr ^= lfsr >> 17;
        lfsr ^= lfsr << 5;
        let noise = ((lfsr & 0xFFFF) as f32 / 32768.0) - 1.0;

        let click_env = (-t * 420.0).exp();
        let body_env = (-t * 165.0).exp();
        let body = (TAU * 420.0 * t).sin() * 0.7 + (TAU * 980.0 * t).sin() * 0.35;
        let val = ((noise * 0.55 * click_env + body * body_env) * vol * 0.65).clamp(-1.0, 1.0);
        samples.push((val * 32767.0) as i16);
    }
    encode_wav_i16_mono(sr, &samples)
}

/// Gentle Apple-Watch-like muted tactile pip.
fn build_soft_click(vol: f32) -> Vec<u8> {
    let sr = 44_100u32;
    let n = (sr as f32 * 0.024) as usize;
    let mut samples = Vec::with_capacity(n);
    for i in 0..n {
        let t = i as f32 / sr as f32;
        let env = (1.0 - (-t * 1800.0).exp()) * (-t * 190.0).exp();
        let freq = 660.0 + 300.0 * (-t * 220.0).exp();
        let val = ((TAU * freq * t).sin() * env * vol * 0.58).clamp(-1.0, 1.0);
        samples.push((val * 32767.0) as i16);
    }
    encode_wav_i16_mono(sr, &samples)
}

/// Silky rising two-tone hover pop sound.
fn build_pop_open(vol: f32) -> Vec<u8> {
    let sr = 44_100u32;
    let n = (sr as f32 * 0.085) as usize;
    let mut samples = Vec::with_capacity(n);
    for i in 0..n {
        let t = i as f32 / sr as f32;
        let env = (t * 95.0).min(1.0) * (-t * 36.0).exp();
        let freq = 420.0 + 520.0 * (1.0 - (-t * 48.0).exp());
        let s = (TAU * freq * t).sin() * 0.72 + (TAU * freq * 1.5 * t).sin() * 0.28;
        let val = (s * env * vol * 0.28).clamp(-1.0, 1.0);
        samples.push((val * 32767.0) as i16);
    }
    encode_wav_i16_mono(sr, &samples)
}

/// Crisp double-harmonic clipboard copy chime.
fn build_copy_chime(vol: f32) -> Vec<u8> {
    let sr = 44_100u32;
    let n = (sr as f32 * 0.14) as usize;
    let mut samples = Vec::with_capacity(n);
    for i in 0..n {
        let t = i as f32 / sr as f32;
        let env1 = (t * 600.0).min(1.0) * (-t * 28.0).exp();
        let t2 = (t - 0.045).max(0.0);
        let env2 = if t > 0.045 {
            (t2 * 600.0).min(1.0) * (-t2 * 26.0).exp()
        } else {
            0.0
        };
        let s1 = (TAU * 880.0 * t).sin() * env1 * 0.5;
        let s2 = (TAU * 1318.5 * t2).sin() * env2 * 0.55;
        let val = ((s1 + s2) * vol * 0.44).clamp(-1.0, 1.0);
        samples.push((val * 32767.0) as i16);
    }
    encode_wav_i16_mono(sr, &samples)
}
