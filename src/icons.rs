use eframe::egui::{Color32, Painter, Pos2, Rect, Stroke, Vec2};
use std::f32::consts::TAU;

/// Crisp procedural vector icons drawn directly via egui::Painter (no external assets/emojis).
pub fn draw_gear(p: &Painter, c: Pos2, r: f32, color: Color32) {
    let stroke = Stroke::new(1.5_f32, color);
    p.circle_stroke(c, r * 0.42, stroke);
    p.circle_stroke(c, r * 0.72, Stroke::new(1.1_f32, color));
    let teeth = 8;
    for i in 0..teeth {
        let a = i as f32 * TAU / teeth as f32;
        let dir = Vec2::new(a.cos(), a.sin());
        p.line_segment([c + dir * (r * 0.7), c + dir * (r * 1.05)], stroke);
    }
}

pub fn draw_refresh(p: &Painter, c: Pos2, r: f32, color: Color32, spin: f32) {
    let segs = 18;
    let start = spin;
    let span = TAU * 0.76;
    let pts: Vec<Pos2> = (0..=segs)
        .map(|i| {
            let a = start + span * (i as f32 / segs as f32);
            c + Vec2::new(a.cos(), a.sin()) * r
        })
        .collect();
    p.add(eframe::egui::Shape::line(pts, Stroke::new(1.6_f32, color)));
    let end_a = start + span;
    let tip = c + Vec2::new(end_a.cos(), end_a.sin()) * r;
    let tangent = Vec2::new(-end_a.sin(), end_a.cos());
    let normal = Vec2::new(end_a.cos(), end_a.sin());
    p.line_segment([tip, tip - tangent * (r * 0.55) + normal * (r * 0.35)], Stroke::new(1.6_f32, color));
    p.line_segment([tip, tip - tangent * (r * 0.5) - normal * (r * 0.35)], Stroke::new(1.6_f32, color));
}

pub fn draw_copy(p: &Painter, c: Pos2, r: f32, color: Color32) {
    let s = Stroke::new(1.4_f32, color);
    let back = Rect::from_center_size(c + Vec2::new(-r * 0.22, -r * 0.22), Vec2::splat(r * 1.1));
    let front = Rect::from_center_size(c + Vec2::new(r * 0.22, r * 0.22), Vec2::splat(r * 1.1));
    p.rect_stroke(back, 2.0, s, eframe::egui::StrokeKind::Middle);
    p.rect_stroke(front, 2.0, s, eframe::egui::StrokeKind::Middle);
}

pub fn draw_eye(p: &Painter, c: Pos2, r: f32, color: Color32, masked: bool) {
    let s = Stroke::new(1.45_f32, color);
    let segs = 12;
    let top: Vec<Pos2> = (0..=segs)
        .map(|i| {
            let t = i as f32 / segs as f32;
            let x = (t - 0.5) * 2.0 * r * 1.08;
            let y = -((t * std::f32::consts::PI).sin()) * r * 0.62;
            c + Vec2::new(x, y)
        })
        .collect();
    let bot: Vec<Pos2> = (0..=segs)
        .map(|i| {
            let t = i as f32 / segs as f32;
            let x = (t - 0.5) * 2.0 * r * 1.08;
            let y = ((t * std::f32::consts::PI).sin()) * r * 0.62;
            c + Vec2::new(x, y)
        })
        .collect();
    p.add(eframe::egui::Shape::line(top, s));
    p.add(eframe::egui::Shape::line(bot, s));
    p.circle_filled(c, r * 0.28, color);
    if masked {
        p.line_segment(
            [c + Vec2::new(-r * 0.95, r * 0.78), c + Vec2::new(r * 0.95, -r * 0.78)],
            Stroke::new(1.8_f32, color),
        );
    }
}

pub fn draw_pin(p: &Painter, c: Pos2, r: f32, color: Color32, pinned: bool) {
    let fill = if pinned { color } else { Color32::TRANSPARENT };
    p.circle_filled(c + Vec2::new(0.0, -r * 0.25), r * 0.42, fill);
    p.circle_stroke(c + Vec2::new(0.0, -r * 0.25), r * 0.42, Stroke::new(1.5_f32, color));
    p.line_segment(
        [c + Vec2::new(0.0, r * 0.17), c + Vec2::new(0.0, r * 0.92)],
        Stroke::new(1.6_f32, color),
    );
}
