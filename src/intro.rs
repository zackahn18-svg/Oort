#![allow(dead_code)]

use crate::engine::{
    EnginePaintCallback, EngineVertex, FoliageInstance, MAT_BARK, MAT_CANOPY, MAT_EMISSIVE_FLAME,
    MAT_EMISSIVE_WINDOW, MAT_FIREFLY, MAT_TERRAIN, MAT_THATCH, MAT_TIMBER, MangroveRenderEngine, ScenePackage,
    SceneUniforms, WaterVertex,
};
use crate::lang::Language;
use crate::ui::OCHRE_STONE;
use eframe::{egui, egui_wgpu};
use glam::Vec3;
use std::time::Duration;

/// Total duration of the serene nighttime mangrove river startup animation.
pub const INTRO_TOTAL_SECS: f32 = 5.0;
/// Smooth fade-out window (`4.0s -> 5.0s`) into the Ochre-Tinted Stone GUI canvas.
pub const INTRO_DISSOLVE_START_SECS: f32 = 4.0;
/// Target count for hardware-instanced alpha-cut mangrove leaf sprigs and riverbank reeds.
pub const TARGET_FOLIAGE_INSTANCES: usize = 4_600;

struct ActiveIntroState {
    elapsed_secs: f32,
    gpu_registered: bool,
}

/// 5-second high-poly 3D startup intro driven by `MangroveRenderEngine` (`src/engine.rs`)
/// on native Metal / Vulkan / DirectX 12. Features a serene overgrown nighttime mangrove river,
/// starlit sky, and torch-lit stilt house with zero text or branding overlays.
pub struct StartupIntro {
    active: Option<ActiveIntroState>,
}

impl StartupIntro {
    /// Creates the startup intro controller; skips immediately when `animation_intensity == 0`.
    pub fn new(animation_intensity: u8) -> Self {
        if animation_intensity == 0 {
            return Self { active: None };
        }
        Self {
            active: Some(ActiveIntroState {
                elapsed_secs: 0.0,
                gpu_registered: false,
            }),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    pub fn resources_freed(&self) -> bool {
        self.active.is_none()
    }

    /// Immediately ends the intro and frees all GPU buffers, textures, shadow map, and pipelines.
    pub fn skip_and_free(&mut self, render_state: Option<&egui_wgpu::RenderState>) {
        if let Some(assets) = self.active.take()
            && assets.gpu_registered
            && let Some(rs) = render_state
        {
            rs.renderer
                .write()
                .callback_resources
                .remove::<MangroveRenderEngine>();
        }
    }

    /// Advances the 5-second intro clock. Returns `(still_active, dissolve_alpha)`.
    pub fn advance_clock(&mut self, dt_secs: f32, animation_intensity: u8) -> (bool, f32) {
        if animation_intensity == 0 {
            self.active = None;
            return (false, 1.0);
        }
        let Some(ref mut assets) = self.active else {
            return (false, 1.0);
        };

        let clamped_dt = dt_secs.clamp(0.0, 0.1);
        assets.elapsed_secs += clamped_dt;

        if assets.elapsed_secs >= INTRO_TOTAL_SECS {
            return (false, 1.0);
        }
        (true, compute_dissolve(assets.elapsed_secs))
    }

    /// Renders the high-poly 3D mangrove river scene and fades smoothly to `#D6CFC2` (`4.0s..5.0s`).
    /// Contains zero text, slogans, or branding overlays.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        render_state: Option<&egui_wgpu::RenderState>,
        _language: Language,
        animation_intensity: u8,
    ) -> bool {
        if animation_intensity == 0 {
            self.skip_and_free(render_state);
            return false;
        }
        if self.active.is_none() {
            return false;
        }

        let (dt, skip_pressed) = ui.input(|i| {
            let clicked = i.pointer.any_click();
            let key_skip = i.key_pressed(egui::Key::Escape)
                || i.key_pressed(egui::Key::Space)
                || i.key_pressed(egui::Key::Enter);
            (i.stable_dt, clicked || key_skip)
        });

        if skip_pressed {
            self.skip_and_free(render_state);
            ui.ctx().request_repaint();
            return false;
        }

        let (still_running, dissolve) = self.advance_clock(dt, animation_intensity);
        if !still_running {
            self.skip_and_free(render_state);
            ui.ctx().request_repaint();
            return false;
        }

        let intensity = (f32::from(animation_intensity) / 100.0).clamp(0.0, 1.0);
        let elapsed = self.active.as_ref().map(|a| a.elapsed_secs).unwrap_or(0.0);
        let progress = (elapsed / INTRO_TOTAL_SECS).clamp(0.0, 1.0);

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(OCHRE_STONE))
            .show(ui, |ui| {
                let rect = ui.max_rect();
                let painter = ui.painter_at(rect);

                if let Some(rs) = render_state {
                    if let Some(ref mut a) = self.active {
                        a.gpu_registered = true;
                    }
                    let aspect = (rect.width() / rect.height().max(1.0)).max(0.2);
                    let uniforms =
                        build_frame_uniforms(elapsed, progress, dissolve, intensity, aspect);
                    let cb = egui_wgpu::Callback::new_paint_callback(
                        rect,
                        EnginePaintCallback {
                            uniforms,
                            target_format: rs.target_format,
                            scene_builder: build_high_poly_mangrove_scene,
                        },
                    );
                    painter.add(cb);
                } else {
                    let night = egui::Color32::from_rgb(10, 18, 32);
                    painter.rect_filled(rect, 0.0, blend_color(night, OCHRE_STONE, dissolve));
                }
            });

        ui.ctx().request_repaint_after(Duration::from_millis(16));
        true
    }
}

/// Smooth cubic Hermite fade factor (`0.0` before `4.0s`, `1.0` at `5.0s`).
pub fn compute_dissolve(elapsed_secs: f32) -> f32 {
    let span = (INTRO_TOTAL_SECS - INTRO_DISSOLVE_START_SECS).max(0.001);
    let t = ((elapsed_secs - INTRO_DISSOLVE_START_SECS) / span).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

fn build_frame_uniforms(
    elapsed: f32,
    progress: f32,
    dissolve: f32,
    intensity: f32,
    aspect: f32,
) -> SceneUniforms {
    let ease = progress * progress * (3.0 - 2.0 * progress);
    let pos = Vec3::new(
        -1.6 + ease * 2.25,
        1.55 + ease * 0.87 + (progress * std::f32::consts::PI).sin() * 0.14,
        10.4 - ease * 11.6,
    );
    let target = Vec3::new(0.8 + ease * 2.55, 3.05 + ease * 0.22, -13.0);

    let t = elapsed * intensity;
    let f1 = 1.0 + 0.17 * (t * 9.3).sin() + 0.09 * (t * 17.1).cos();
    let f2 = 1.0 + 0.15 * (t * 11.7 + 1.3).sin() + 0.08 * (t * 19.4).cos();
    let f3 = 1.0 + 0.13 * (t * 8.1 + 2.7).sin() + 0.07 * (t * 15.2).cos();
    let fh = 1.0 + 0.05 * (t * 2.6).sin();

    let lights = [
        // Standing river/jetty torches near the stilt house
        [1.45, 2.08, -7.45, 3.8 * f1],
        [3.42, 1.98, -8.05, 3.4 * f2],
        // Veranda torches mounted directly on the stilt house
        [1.32, 3.92, -10.96, 3.6 * f3],
        // Warm glowing stilt-house interior & porch lantern
        [3.60, 3.35, -12.60, 4.9 * fh],
    ];

    SceneUniforms::build_frame(
        pos, target, aspect, elapsed, progress, dissolve, intensity, lights,
    )
}

struct WorldBuilder {
    vertices: Vec<EngineVertex>,
    indices: Vec<u32>,
}

impl WorldBuilder {
    fn new() -> Self {
        Self {
            vertices: Vec::with_capacity(64_000),
            indices: Vec::with_capacity(320_000),
        }
    }

    fn push_vertex(
        &mut self,
        pos: [f32; 3],
        normal: [f32; 3],
        uv: [f32; 2],
        color: [f32; 3],
        material: f32,
    ) -> u32 {
        let idx = self.vertices.len() as u32;
        let n = Vec3::from_array(normal).normalize_or(Vec3::Y).to_array();
        self.vertices.push(EngineVertex {
            pos,
            normal: n,
            uv,
            color,
            material,
        });
        idx
    }

    fn push_tri(&mut self, a: u32, b: u32, c: u32) {
        self.indices.extend_from_slice(&[a, b, c]);
    }

    fn push_quad(&mut self, a: u32, b: u32, c: u32, d: u32) {
        self.indices.extend_from_slice(&[a, b, c, a, c, d]);
    }

    fn add_box(&mut self, center: [f32; 3], half: [f32; 3], color: [f32; 3], material: f32) {
        let [cx, cy, cz] = center;
        let [hx, hy, hz] = half;
        let faces: [([f32; 3], [[f32; 3]; 4]); 6] = [
            (
                [1.0, 0.0, 0.0],
                [
                    [cx + hx, cy - hy, cz - hz],
                    [cx + hx, cy - hy, cz + hz],
                    [cx + hx, cy + hy, cz + hz],
                    [cx + hx, cy + hy, cz - hz],
                ],
            ),
            (
                [-1.0, 0.0, 0.0],
                [
                    [cx - hx, cy - hy, cz + hz],
                    [cx - hx, cy - hy, cz - hz],
                    [cx - hx, cy + hy, cz - hz],
                    [cx - hx, cy + hy, cz + hz],
                ],
            ),
            (
                [0.0, 1.0, 0.0],
                [
                    [cx - hx, cy + hy, cz + hz],
                    [cx - hx, cy + hy, cz - hz],
                    [cx + hx, cy + hy, cz - hz],
                    [cx + hx, cy + hy, cz + hz],
                ],
            ),
            (
                [0.0, -1.0, 0.0],
                [
                    [cx - hx, cy - hy, cz - hz],
                    [cx - hx, cy - hy, cz + hz],
                    [cx + hx, cy - hy, cz + hz],
                    [cx + hx, cy - hy, cz - hz],
                ],
            ),
            (
                [0.0, 0.0, 1.0],
                [
                    [cx - hx, cy - hy, cz + hz],
                    [cx + hx, cy - hy, cz + hz],
                    [cx + hx, cy + hy, cz + hz],
                    [cx - hx, cy + hy, cz + hz],
                ],
            ),
            (
                [0.0, 0.0, -1.0],
                [
                    [cx + hx, cy - hy, cz - hz],
                    [cx - hx, cy - hy, cz - hz],
                    [cx - hx, cy + hy, cz - hz],
                    [cx + hx, cy + hy, cz - hz],
                ],
            ),
        ];
        let uvs = [[0.0, 0.0], [1.0, 0.0], [1.0, 1.0], [0.0, 1.0]];
        for (normal, corners) in faces {
            let i0 = self.push_vertex(corners[0], normal, uvs[0], color, material);
            let i1 = self.push_vertex(corners[1], normal, uvs[1], color, material);
            let i2 = self.push_vertex(corners[2], normal, uvs[2], color, material);
            let i3 = self.push_vertex(corners[3], normal, uvs[3], color, material);
            self.push_quad(i0, i1, i2, i3);
        }
    }

    fn add_tube(
        &mut self,
        points: &[Vec3],
        radii: &[f32],
        sides: usize,
        base_color: [f32; 3],
        tip_color: [f32; 3],
        material: f32,
    ) {
        if points.len() < 2 || points.len() != radii.len() || sides < 3 {
            return;
        }
        let rings = points.len();
        let start = self.vertices.len() as u32;

        for r_idx in 0..rings {
            let p = points[r_idx];
            let radius = radii[r_idx];
            let t = r_idx as f32 / (rings - 1) as f32;
            let color = lerp3(base_color, tip_color, t);

            let tangent = if r_idx == 0 {
                (points[1] - points[0]).normalize_or(Vec3::Y)
            } else if r_idx + 1 == rings {
                (points[rings - 1] - points[rings - 2]).normalize_or(Vec3::Y)
            } else {
                (points[r_idx + 1] - points[r_idx - 1]).normalize_or(Vec3::Y)
            };

            let ref_up = if tangent.y.abs() > 0.9 {
                Vec3::X
            } else {
                Vec3::Y
            };
            let right = tangent.cross(ref_up).normalize_or(Vec3::X);
            let forward = right.cross(tangent).normalize_or(Vec3::Z);

            for s in 0..sides {
                let u = s as f32 / sides as f32;
                let ang = u * std::f32::consts::TAU;
                let normal = (right * ang.cos() + forward * ang.sin()).normalize_or(Vec3::Y);
                let pos = p + normal * radius;
                self.push_vertex(pos.to_array(), normal.to_array(), [u, t], color, material);
            }
        }

        let stride = sides as u32;
        for r_idx in 0..(rings - 1) {
            let row0 = start + (r_idx as u32) * stride;
            let row1 = row0 + stride;
            for s in 0..sides {
                let next = (s + 1) % sides;
                self.push_quad(
                    row0 + s as u32,
                    row0 + next as u32,
                    row1 + next as u32,
                    row1 + s as u32,
                );
            }
        }
    }

    /// Subdivides an icosahedron twice (`20 * 16 = 320` triangles per canopy dome).
    fn add_canopy_dome(
        &mut self,
        center: Vec3,
        radii: Vec3,
        color_a: [f32; 3],
        color_b: [f32; 3],
        rng: &mut Rng32,
    ) {
        let phi = (1.0 + 5.0_f32.sqrt()) * 0.5;
        let base_verts = [
            Vec3::new(-1.0, phi, 0.0),
            Vec3::new(1.0, phi, 0.0),
            Vec3::new(-1.0, -phi, 0.0),
            Vec3::new(1.0, -phi, 0.0),
            Vec3::new(0.0, -1.0, phi),
            Vec3::new(0.0, 1.0, phi),
            Vec3::new(0.0, -1.0, -phi),
            Vec3::new(0.0, 1.0, -phi),
            Vec3::new(phi, 0.0, -1.0),
            Vec3::new(phi, 0.0, 1.0),
            Vec3::new(-phi, 0.0, -1.0),
            Vec3::new(-phi, 0.0, 1.0),
        ];
        let base_tris: [[usize; 3]; 20] = [
            [0, 11, 5],
            [0, 5, 1],
            [0, 1, 7],
            [0, 7, 10],
            [0, 10, 11],
            [1, 5, 9],
            [5, 11, 4],
            [11, 10, 2],
            [10, 7, 6],
            [7, 1, 8],
            [3, 9, 4],
            [3, 4, 2],
            [3, 2, 6],
            [3, 6, 8],
            [3, 8, 9],
            [4, 9, 5],
            [2, 4, 11],
            [6, 2, 10],
            [8, 6, 7],
            [9, 8, 1],
        ];

        let mut tris: Vec<[Vec3; 3]> = Vec::with_capacity(320);
        for tri in base_tris {
            let v0 = base_verts[tri[0]].normalize();
            let v1 = base_verts[tri[1]].normalize();
            let v2 = base_verts[tri[2]].normalize();
            subdivide_tri(v0, v1, v2, 2, &mut tris);
        }

        for st in tris {
            let mut ids = [0u32; 3];
            for k in 0..3 {
                let n = st[k];
                let bump = 0.88 + 0.24 * (n.x * 4.5 + n.z * 3.9).sin().abs();
                let jitter = 0.95 + rng.next_f32() * 0.10;
                let p = center + n * radii * (bump * jitter);
                let u = n.x * 0.5 + 0.5;
                let v = n.z * 0.5 + 0.5;
                let col = lerp3(color_a, color_b, (n.y * 0.5 + 0.5).clamp(0.0, 1.0));
                ids[k] = self.push_vertex(p.to_array(), n.to_array(), [u, v], col, MAT_CANOPY);
            }
            self.push_tri(ids[0], ids[1], ids[2]);
        }
    }

    fn add_torch(&mut self, base: Vec3, height: f32, rng: &mut Rng32) {
        let top = base + Vec3::new(0.0, height, 0.0);
        let mid = base
            + Vec3::new(
                (rng.next_f32() - 0.5) * 0.04,
                height * 0.5,
                (rng.next_f32() - 0.5) * 0.04,
            );
        self.add_tube(
            &[base, mid, top],
            &[0.070, 0.058, 0.052],
            12,
            [0.14, 0.095, 0.062],
            [0.24, 0.16, 0.095],
            MAT_TIMBER,
        );
        self.add_tube(
            &[
                top + Vec3::new(0.0, -0.02, 0.0),
                top + Vec3::new(0.0, 0.08, 0.0),
                top + Vec3::new(0.0, 0.17, 0.0),
            ],
            &[0.066, 0.115, 0.132],
            12,
            [0.11, 0.09, 0.08],
            [0.19, 0.12, 0.08],
            MAT_TIMBER,
        );
        // High-poly multi-ring flickering torch flame feeding HDR bloom.
        self.add_tube(
            &[
                top + Vec3::new(0.0, 0.12, 0.0),
                top + Vec3::new(0.0, 0.28, 0.0),
                top + Vec3::new(0.0, 0.48, 0.0),
                top + Vec3::new(0.0, 0.68, 0.0),
            ],
            &[0.088, 0.122, 0.072, 0.008],
            12,
            [1.0, 0.42, 0.06],
            [1.0, 0.94, 0.52],
            MAT_EMISSIVE_FLAME,
        );
    }
}

fn subdivide_tri(v0: Vec3, v1: Vec3, v2: Vec3, depth: u32, out: &mut Vec<[Vec3; 3]>) {
    if depth == 0 {
        out.push([v0, v1, v2]);
        return;
    }
    let m01 = (v0 + v1).normalize();
    let m12 = (v1 + v2).normalize();
    let m20 = (v2 + v0).normalize();
    subdivide_tri(v0, m01, m20, depth - 1, out);
    subdivide_tri(v1, m12, m01, depth - 1, out);
    subdivide_tri(v2, m20, m12, depth - 1, out);
    subdivide_tri(m01, m12, m20, depth - 1, out);
}

/// Builds the complete high-poly mangrove river & torch-lit stilt house `ScenePackage`:
/// - ~125k static displaced PBR triangles (terrain, 16 mangroves, prop roots, stilt house, torches, water)
/// - ~220k hardware-instanced alpha-cut foliage triangles (`4,600` curved leaf & reed cards)
pub fn build_high_poly_mangrove_scene() -> ScenePackage {
    let mut world = WorldBuilder::new();
    let mut rng = Rng32(0x00A7_B9C3);

    let x_min = -28.0_f32;
    let x_max = 28.0_f32;
    let z_min = -44.0_f32;
    let z_max = 15.0_f32;

    // 1. High-poly displaced riverbed and overgrown banks (140 x 140 quads = 39,200 tris).
    let tx_count = 140usize;
    let tz_count = 140usize;
    let terrain_start = world.vertices.len() as u32;
    for iz in 0..=tz_count {
        let vz = iz as f32 / tz_count as f32;
        let z = z_min + (z_max - z_min) * vz;
        for ix in 0..=tx_count {
            let vx = ix as f32 / tx_count as f32;
            let x = x_min + (x_max - x_min) * vx;
            let y = terrain_height(x, z);
            let h_dx = (terrain_height(x + 0.20, z) - terrain_height(x - 0.20, z)) / 0.40;
            let h_dz = (terrain_height(x, z + 0.20) - terrain_height(x, z - 0.20)) / 0.40;

            let mud = [0.095, 0.080, 0.056];
            let moss = [0.068, 0.132, 0.072];
            let fern_bank = [0.088, 0.175, 0.084];
            let blend = ((y + 0.22) / 1.45).clamp(0.0, 1.0);
            let mut col = lerp3(mud, moss, blend);
            if y > 0.72 {
                col = lerp3(col, fern_bank, ((y - 0.72) / 1.75).clamp(0.0, 1.0));
            }
            world.push_vertex(
                [x, y, z],
                [-h_dx, 1.0, -h_dz],
                [vx * 12.0, vz * 12.0],
                col,
                MAT_TERRAIN,
            );
        }
    }
    let t_stride = (tx_count + 1) as u32;
    for iz in 0..tz_count {
        for ix in 0..tx_count {
            let a = terrain_start + iz as u32 * t_stride + ix as u32;
            world.push_quad(a, a + 1, a + t_stride + 1, a + t_stride);
        }
    }

    // 2. High-poly displaced planar-reflective river water grid (160 x 160 quads = 51,200 tris).
    let wx_count = 160usize;
    let wz_count = 160usize;
    let mut water_vertices = Vec::with_capacity((wx_count + 1) * (wz_count + 1));
    let mut water_indices = Vec::with_capacity(wx_count * wz_count * 6);
    for iz in 0..=wz_count {
        let vz = iz as f32 / wz_count as f32;
        let z = z_min + (z_max - z_min) * vz;
        for ix in 0..=wx_count {
            let vx = ix as f32 / wx_count as f32;
            let x = x_min + (x_max - x_min) * vx;
            water_vertices.push(WaterVertex {
                pos: [x, 0.0, z],
                uv: [vx, vz],
            });
        }
    }
    let w_stride = (wx_count + 1) as u32;
    for iz in 0..wz_count {
        for ix in 0..wx_count {
            let a = iz as u32 * w_stride + ix as u32;
            water_indices.extend_from_slice(&[
                a,
                a + 1,
                a + w_stride + 1,
                a,
                a + w_stride + 1,
                a + w_stride,
            ]);
        }
    }

    // 3. Curved high-poly foliage card mesh (`8 x 3` quads = 48 tris per hardware instance).
    let cx_seg = 4usize;
    let cy_seg = 6usize;
    let mut card_vertices = Vec::with_capacity((cx_seg + 1) * (cy_seg + 1));
    let mut card_indices = Vec::with_capacity(cx_seg * cy_seg * 6);
    for iy in 0..=cy_seg {
        let v = iy as f32 / cy_seg as f32;
        let bend_z = v * v * 0.28;
        for ix in 0..=cx_seg {
            let u = ix as f32 / cx_seg as f32;
            let x = (u - 0.5) * 1.0;
            let cup_z = -((u - 0.5) * (u - 0.5)) * 0.26;
            card_vertices.push(WaterVertex {
                pos: [x, v, bend_z + cup_z],
                uv: [u, v],
            });
        }
    }
    let c_stride = (cx_seg + 1) as u32;
    for iy in 0..cy_seg {
        for ix in 0..cx_seg {
            let a = iy as u32 * c_stride + ix as u32;
            card_indices.extend_from_slice(&[
                a,
                a + 1,
                a + c_stride + 1,
                a,
                a + c_stride + 1,
                a + c_stride,
            ]);
        }
    }

    // 4. Sixteen high-poly mangrove trees with twisted trunks, aerial prop roots, and canopy domes.
    let trees: [([f32; 2], f32, f32); 16] = [
        ([-6.2, 4.4], 5.8, 0.88),
        ([-5.4, -1.6], 6.4, 0.94),
        ([-6.8, -7.8], 7.1, 1.06),
        ([-4.9, -14.4], 6.3, 0.97),
        ([-7.6, -21.2], 7.6, 1.12),
        ([-4.4, -27.5], 6.9, 1.02),
        ([5.8, 3.8], 6.0, 0.89),
        ([6.5, -2.5], 6.6, 0.98),
        ([8.6, -9.2], 7.2, 1.05),
        ([9.8, -16.8], 7.9, 1.18),
        ([7.2, -23.5], 7.0, 1.03),
        ([3.2, -29.8], 7.5, 1.10),
        ([-11.2, -10.5], 8.3, 1.25),
        ([11.4, -12.2], 8.1, 1.20),
        ([-10.2, -26.0], 8.0, 1.16),
        ([11.0, -25.0], 7.8, 1.14),
    ];

    let mut foliage_instances = Vec::with_capacity(TARGET_FOLIAGE_INSTANCES);

    for ([tx, tz], height, scale) in trees {
        let base_y = terrain_height(tx, tz).min(0.18);
        let lean_dir = if tx < 0.0 { 1.0 } else { -1.0 };
        let lean_x = lean_dir * (1.2 + rng.next_f32() * 1.15) * scale;
        let lean_z = (rng.next_f32() - 0.5) * 1.4 * scale;

        let mut trunk_pts = Vec::with_capacity(10);
        let mut trunk_r = Vec::with_capacity(10);
        for i in 0..10 {
            let t = i as f32 / 9.0;
            let curve = t * t;
            let wobble = (t * std::f32::consts::PI).sin() * 0.28 * lean_dir;
            trunk_pts.push(Vec3::new(
                tx + lean_x * curve + wobble,
                base_y + height * t,
                tz + lean_z * curve,
            ));
            trunk_r.push((0.42 - t * 0.27) * scale);
        }
        world.add_tube(
            &trunk_pts,
            &trunk_r,
            16,
            [0.145, 0.105, 0.072],
            [0.21, 0.16, 0.108],
            MAT_BARK,
        );

        // Eight arching aerial mangrove prop roots plunging into the river water.
        for ri in 0..8 {
            let ang = (ri as f32 / 8.0) * std::f32::consts::TAU + (rng.next_f32() - 0.5) * 0.36;
            let attach_t = 0.18 + rng.next_f32() * 0.26;
            let start_pt = Vec3::new(
                tx + lean_x * attach_t * attach_t,
                base_y + height * attach_t,
                tz + lean_z * attach_t * attach_t,
            );
            let reach = (1.65 + rng.next_f32() * 1.25) * scale;
            let end_pt = Vec3::new(tx + ang.cos() * reach, -0.58, tz + ang.sin() * reach);

            let mut r_pts = Vec::with_capacity(9);
            let mut r_rad = Vec::with_capacity(9);
            for s in 0..9 {
                let u = s as f32 / 8.0;
                let arch_y = (1.0 - u) * start_pt.y
                    + u * end_pt.y
                    + (u * std::f32::consts::PI).sin() * (0.58 + rng.next_f32() * 0.06);
                r_pts.push(Vec3::new(
                    start_pt.x + (end_pt.x - start_pt.x) * u,
                    arch_y,
                    start_pt.z + (end_pt.z - start_pt.z) * u,
                ));
                r_rad.push((0.118 - u * 0.048) * scale);
            }
            world.add_tube(
                &r_pts,
                &r_rad,
                10,
                [0.135, 0.098, 0.068],
                [0.090, 0.072, 0.052],
                MAT_BARK,
            );
        }

        // Six twice-subdivided canopy domes + dense alpha-cut instanced mangrove leaf sprigs.
        let crown = trunk_pts[9];
        for ci in 0..6 {
            let ca = (ci as f32 / 6.0) * std::f32::consts::TAU + rng.next_f32() * 0.5;
            let dist = if ci == 0 {
                0.0
            } else {
                (1.15 + rng.next_f32() * 1.15) * scale
            };
            let c_pos = Vec3::new(
                crown.x + ca.cos() * dist,
                crown.y
                    + if ci == 0 {
                        0.45
                    } else {
                        -0.25 + rng.next_f32() * 0.85
                    },
                crown.z + ca.sin() * dist,
            );
            let r_xz = (1.45 + rng.next_f32() * 0.72) * scale;
            let r_y = (0.94 + rng.next_f32() * 0.42) * scale;
            world.add_canopy_dome(
                c_pos,
                Vec3::new(r_xz, r_y, r_xz),
                [0.050, 0.135, 0.086],
                [0.118, 0.255, 0.138],
                &mut rng,
            );

            // Scatter 32 alpha-cut leaf sprig instances around every canopy dome.
            for _ in 0..32 {
                let theta = rng.next_f32() * std::f32::consts::TAU;
                let phi = (rng.next_f32() * 1.85 - 0.85).clamp(-1.0, 1.0);
                let ring = (1.0 - phi * phi).sqrt();
                let dir = Vec3::new(theta.cos() * ring, phi, theta.sin() * ring);
                let shell = c_pos + dir * Vec3::new(r_xz * 0.96, r_y * 0.94, r_xz * 0.96);
                let s = (0.48 + rng.next_f32() * 0.52) * scale;
                let shade = 0.78 + rng.next_f32() * 0.42;
                foliage_instances.push(FoliageInstance {
                    pos_scale: [shell.x, shell.y, shell.z, s],
                    rot_wind: [
                        rng.next_f32() * std::f32::consts::TAU,
                        (rng.next_f32() - 0.3) * 1.2,
                        (rng.next_f32() - 0.5) * 0.9,
                        rng.next_f32() * 6.28318,
                    ],
                    tint_kind: [0.068 * shade, 0.195 * shade, 0.105 * shade, 0.0],
                });
            }
        }
    }

    // Fill remaining instance budget with lush overgrown riverbank reeds & hanging ferns.
    while foliage_instances.len() < TARGET_FOLIAGE_INSTANCES {
        let side = if rng.next_f32() < 0.5 { -1.0 } else { 1.0 };
        let z = -37.0 + rng.next_f32() * 48.0;
        let center_x = river_center_x(z);
        let bank_dist = 3.55 + rng.next_f32() * 6.2;
        let x = center_x + side * bank_dist;
        if (x - 3.6).abs() < 3.0 && (z + 13.2).abs() < 2.9 {
            continue;
        }
        let y = terrain_height(x, z).max(-0.22);
        let scale = 0.80 + rng.next_f32() * 1.15;
        let shade = 0.72 + rng.next_f32() * 0.52;
        foliage_instances.push(FoliageInstance {
            pos_scale: [x, y, z, scale],
            rot_wind: [
                rng.next_f32() * std::f32::consts::TAU,
                (rng.next_f32() - 0.5) * 0.38,
                (rng.next_f32() - 0.5) * 0.25,
                rng.next_f32() * 6.28318,
            ],
            tint_kind: [0.088 * shade, 0.215 * shade, 0.095 * shade, 1.0],
        });
    }

    // 5. High-poly wooden stilt house overlooking the river bend (x = 3.6, z = -13.2).
    let hx = 3.6_f32;
    let hz = -13.2_f32;
    let deck_y = 2.05_f32;
    let timber_dark = [0.16, 0.105, 0.068];
    let timber_mid = [0.28, 0.185, 0.115];
    let timber_light = [0.36, 0.24, 0.148];
    let thatch_dark = [0.22, 0.16, 0.095];
    let thatch_mid = [0.34, 0.25, 0.14];
    let window_glow = [1.0, 0.80, 0.42];

    for sx in [-2.05_f32, 0.0, 2.05] {
        for sz in [-1.85_f32, 1.85] {
            world.add_tube(
                &[
                    Vec3::new(hx + sx, -0.9, hz + sz),
                    Vec3::new(hx + sx, deck_y + 0.05, hz + sz),
                ],
                &[0.165, 0.142],
                12,
                timber_dark,
                timber_mid,
                MAT_TIMBER,
            );
        }
    }
    world.add_tube(
        &[
            Vec3::new(hx - 2.05, 0.25, hz + 1.85),
            Vec3::new(hx, deck_y - 0.1, hz + 1.85),
        ],
        &[0.062, 0.062],
        8,
        timber_dark,
        timber_dark,
        MAT_TIMBER,
    );
    world.add_tube(
        &[
            Vec3::new(hx + 2.05, 0.25, hz + 1.85),
            Vec3::new(hx, deck_y - 0.1, hz + 1.85),
        ],
        &[0.062, 0.062],
        8,
        timber_dark,
        timber_dark,
        MAT_TIMBER,
    );

    // Individual planked wrap-around deck boards.
    for plank in 0..16 {
        let pz = hz - 2.25 + plank as f32 * 0.30;
        world.add_box(
            [hx, deck_y, pz],
            [2.46, 0.10, 0.135],
            timber_mid,
            MAT_TIMBER,
        );
    }

    // Wooden jetty and steps reaching out toward the water.
    for step in 0..4 {
        let sy = deck_y - 0.36 * (step + 1) as f32;
        let sz = hz + 2.55 + step as f32 * 0.52;
        world.add_box(
            [hx - 1.15, sy, sz],
            [0.68, 0.07, 0.28],
            timber_mid,
            MAT_TIMBER,
        );
    }
    world.add_box(
        [hx - 1.15, 0.42, hz + 4.95],
        [0.74, 0.09, 1.38],
        timber_dark,
        MAT_TIMBER,
    );
    for sx in [-1.68_f32, -0.62] {
        world.add_tube(
            &[
                Vec3::new(hx + sx, -0.65, hz + 6.0),
                Vec3::new(hx + sx, 0.98, hz + 6.0),
            ],
            &[0.10, 0.09],
            10,
            timber_dark,
            timber_mid,
            MAT_TIMBER,
        );
    }

    // Cabin walls & corner veranda posts.
    let wall_y = deck_y + 1.25;
    world.add_box(
        [hx, wall_y, hz - 0.18],
        [1.78, 1.18, 1.62],
        timber_light,
        MAT_TIMBER,
    );
    for px in [-2.28_f32, 2.28] {
        for pz in [-2.18_f32, 2.18] {
            world.add_box(
                [hx + px, deck_y + 1.28, hz + pz],
                [0.095, 1.28, 0.095],
                timber_dark,
                MAT_TIMBER,
            );
        }
    }
    // Veranda railings and balusters.
    world.add_box(
        [hx + 0.72, deck_y + 0.84, hz + 2.18],
        [1.56, 0.055, 0.055],
        timber_dark,
        MAT_TIMBER,
    );
    for bi in 0..7 {
        let bx = hx - 0.65 + bi as f32 * 0.48;
        world.add_box(
            [bx, deck_y + 0.42, hz + 2.18],
            [0.035, 0.42, 0.035],
            timber_mid,
            MAT_TIMBER,
        );
    }
    world.add_box(
        [hx - 2.28, deck_y + 0.84, hz],
        [0.055, 0.055, 2.18],
        timber_dark,
        MAT_TIMBER,
    );
    world.add_box(
        [hx + 2.28, deck_y + 0.84, hz],
        [0.055, 0.055, 2.18],
        timber_dark,
        MAT_TIMBER,
    );

    // Nine-tier layered pitched thatch gable roof with overhanging eaves.
    let roof_tiers = 9usize;
    for tier in 0..roof_tiers {
        let f = tier as f32 / (roof_tiers - 1) as f32;
        let ry = deck_y + 2.46 + f * 1.54;
        let hw = 2.98 * (1.0 - f * 0.88);
        let hd = 2.90;
        let col = lerp3(thatch_dark, thatch_mid, f);
        world.add_box([hx, ry, hz], [hw, 0.145, hd], col, MAT_THATCH);
    }
    world.add_box(
        [hx, deck_y + 4.14, hz],
        [0.22, 0.12, 2.96],
        timber_dark,
        MAT_TIMBER,
    );

    // Individually bent reed bundles soften the stepped roof silhouette.
    for side in [-1.0_f32, 1.0] {
        for i in 0..86 {
            let z = hz - 2.95 + 0.069 * i as f32;
            let overhang = 3.04 + 0.19 * rng.next_f32();
            let tone = lerp3(thatch_dark, thatch_mid, rng.next_f32());
            world.add_tube(&[
                Vec3::new(hx, deck_y + 4.26, z),
                Vec3::new(hx + side * 1.55, deck_y + 3.62, z),
                Vec3::new(hx + side * 2.85, deck_y + 2.81, z),
                Vec3::new(hx + side * overhang, deck_y + 2.35, z),
            ], &[0.085,0.095,0.09,0.034], 6, tone, thatch_mid, MAT_THATCH);
        }
    }

    // A sagging braided cord with amber paper lanterns across the veranda.
    let cord = |u: f32| Vec3::new(hx + 4.6 * (u - 0.5),
        deck_y + 2.32 - 0.29 * (std::f32::consts::TAU * u).sin().abs(), hz + 2.31);
    for i in 0..40 {
        let a = cord(i as f32 / 40.0);
        let b = cord((i+1) as f32 / 40.0);
        world.add_tube(&[a,b], &[0.014,0.014], 5, timber_dark, timber_mid, MAT_TIMBER);
        if i % 5 == 0 && i != 20 {
            let down = |dy: f32| a - Vec3::Y * dy;
            world.add_tube(&[a,down(0.09),down(0.19),down(0.28)],
                &[0.038,0.094,0.094,0.045], 10, [0.85,0.25,0.05], [1.0,0.58,0.14], MAT_EMISSIVE_WINDOW);
            world.add_box(down(0.29).to_array(), [0.05,0.018,0.05], timber_dark, MAT_TIMBER);
        }
    }

    // Depth, parallax and reflection come from the same world-space geometry.
    for i in 0..76 {
        let z = -11.0 + rng.next_f32() * 17.0;
        let side = if i % 2 == 0 { 1.0 } else { -1.0 };
        let x = river_center_x(z) + side * (1.1 + rng.next_f32() * 2.7);
        let y = 0.25 + rng.next_f32() * 2.4;
        let r = 0.009 + 0.012 * rng.next_f32();
        world.add_box([x,y,z], [r;3], [1.0,0.9,rng.next_f32()], MAT_FIREFLY);
    }

    // Warm glowing HDR emissive windows, doorway, mullions, and porch lantern.
    world.add_box(
        [hx - 0.92, wall_y + 0.08, hz + 1.46],
        [0.46, 0.56, 0.05],
        window_glow,
        MAT_EMISSIVE_WINDOW,
    );
    world.add_box(
        [hx - 0.92, wall_y + 0.08, hz + 1.51],
        [0.48, 0.035, 0.02],
        timber_dark,
        MAT_TIMBER,
    );
    world.add_box(
        [hx - 0.92, wall_y + 0.08, hz + 1.51],
        [0.035, 0.58, 0.02],
        timber_dark,
        MAT_TIMBER,
    );

    world.add_box(
        [hx + 0.86, wall_y + 0.16, hz + 1.46],
        [0.44, 0.40, 0.05],
        window_glow,
        MAT_EMISSIVE_WINDOW,
    );
    world.add_box(
        [hx + 0.86, wall_y + 0.16, hz + 1.51],
        [0.46, 0.035, 0.02],
        timber_dark,
        MAT_TIMBER,
    );

    world.add_box(
        [hx - 1.80, wall_y + 0.16, hz - 0.15],
        [0.05, 0.40, 0.46],
        window_glow,
        MAT_EMISSIVE_WINDOW,
    );
    world.add_box(
        [hx + 1.80, wall_y + 0.16, hz - 0.15],
        [0.05, 0.40, 0.46],
        window_glow,
        MAT_EMISSIVE_WINDOW,
    );
    world.add_box(
        [hx - 0.02, wall_y - 0.25, hz + 1.46],
        [0.34, 0.88, 0.05],
        window_glow,
        MAT_EMISSIVE_WINDOW,
    );
    world.add_box(
        [hx - 0.02, deck_y + 2.04, hz + 2.06],
        [0.12, 0.18, 0.12],
        window_glow,
        MAT_EMISSIVE_WINDOW,
    );

    // 6. Six high-poly torches: 3 standing near the stilt house + 3 mounted on the house veranda.
    let torches: [(Vec3, f32); 6] = [
        (Vec3::new(hx - 2.15, -0.35, hz + 5.75), 2.15),
        (Vec3::new(hx - 0.18, -0.35, hz + 5.15), 2.05),
        (Vec3::new(hx - 3.65, -0.15, hz + 1.85), 2.25),
        (Vec3::new(hx - 2.28, deck_y + 0.95, hz + 2.24), 0.95),
        (Vec3::new(hx + 2.28, deck_y + 0.95, hz + 2.24), 0.95),
        (Vec3::new(hx + 2.28, deck_y + 0.95, hz - 1.45), 0.95),
    ];
    for (pos, h) in torches {
        world.add_torch(pos, h, &mut rng);
    }

    ScenePackage {
        world_vertices: world.vertices,
        world_indices: world.indices,
        water_vertices,
        water_indices,
        card_vertices,
        card_indices,
        foliage_instances,
    }
}

fn river_center_x(z: f32) -> f32 {
    (z * 0.10).sin() * 2.1 - 0.4
}

fn terrain_height(x: f32, z: f32) -> f32 {
    let center = river_center_x(z);
    let bank_dist = (x - center).abs();
    let half_width = 4.2 + (z * 0.17).cos() * 0.9;
    let edge = ((bank_dist - half_width) / 4.2).clamp(-0.6, 2.2);
    let base = if edge < 0.0 {
        edge * 1.45 - 0.25
    } else {
        edge * edge * 1.35 + edge * 0.65
    };
    let undulation = (x * 0.34 + z * 0.21).sin() * 0.28 + (x * 0.68 - z * 0.52).cos() * 0.16;
    base + undulation
}

fn blend_color(a: egui::Color32, b: egui::Color32, t: f32) -> egui::Color32 {
    let k = t.clamp(0.0, 1.0);
    let r = (f32::from(a.r()) + (f32::from(b.r()) - f32::from(a.r())) * k).round() as u8;
    let g = (f32::from(a.g()) + (f32::from(b.g()) - f32::from(a.g())) * k).round() as u8;
    let bl = (f32::from(a.b()) + (f32::from(b.b()) - f32::from(a.b())) * k).round() as u8;
    egui::Color32::from_rgb(r, g, bl)
}

fn lerp3(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    [
        a[0] + (b[0] - a[0]) * t,
        a[1] + (b[1] - a[1]) * t,
        a[2] + (b[2] - a[2]) * t,
    ]
}

struct Rng32(u32);

impl Rng32 {
    fn next_u32(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        x
    }

    fn next_f32(&mut self) -> f32 {
        (self.next_u32() as f32) / (u32::MAX as f32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_animation_intensity_skips_intro_and_frees_resources_immediately() {
        let intro = StartupIntro::new(0);
        assert!(!intro.is_active());
        assert!(intro.resources_freed());

        let mut dynamic_intro = StartupIntro::new(100);
        assert!(dynamic_intro.is_active());
        let (still_active, dissolve) = dynamic_intro.advance_clock(0.016, 0);
        assert!(!still_active);
        assert_eq!(dissolve, 1.0);
        assert!(dynamic_intro.resources_freed());
    }

    #[test]
    fn five_second_timeline_fades_smoothly_between_four_and_five_seconds() {
        assert_eq!(INTRO_TOTAL_SECS, 5.0);
        assert_eq!(INTRO_DISSOLVE_START_SECS, 4.0);
        assert_eq!(compute_dissolve(0.0), 0.0);
        assert_eq!(compute_dissolve(3.9), 0.0);
        let mid = compute_dissolve(4.5);
        assert!(mid > 0.2 && mid < 0.8);
        assert_eq!(compute_dissolve(5.0), 1.0);

        let mut intro = StartupIntro::new(100);
        let mut finished = false;
        for _ in 0..100 {
            let (running, _) = intro.advance_clock(0.08, 100);
            if !running {
                finished = true;
                intro.skip_and_free(None);
                break;
            }
        }
        assert!(finished);
        assert!(intro.resources_freed());
    }

    #[test]
    fn high_poly_mangrove_scene_contains_all_materials_and_instanced_foliage() {
        let pkg = build_high_poly_mangrove_scene();
        let world_tris = pkg.world_indices.len() / 3;
        let water_tris = pkg.water_indices.len() / 3;
        let card_tris = pkg.card_indices.len() / 3;
        let inst_tris = card_tris * pkg.foliage_instances.len();
        let total_tris = world_tris + water_tris + inst_tris;

        assert!(
            total_tris >= 300_000,
            "expected >= 300k tris, got {total_tris}"
        );
        assert_eq!(pkg.foliage_instances.len(), TARGET_FOLIAGE_INSTANCES);
        assert!(
            pkg.world_indices
                .iter()
                .all(|&i| (i as usize) < pkg.world_vertices.len())
        );
        assert!(
            pkg.water_indices
                .iter()
                .all(|&i| (i as usize) < pkg.water_vertices.len())
        );
        assert!(
            pkg.card_indices
                .iter()
                .all(|&i| (i as usize) < pkg.card_vertices.len())
        );

        let mut mat_seen = [false; 8];
        for v in &pkg.world_vertices {
            assert!(v.pos.iter().all(|c| c.is_finite()));
            assert!(v.normal.iter().all(|c| c.is_finite()));
            assert!(v.uv.iter().all(|c| c.is_finite()));
            assert!(v.color.iter().all(|c| c.is_finite()));
            let idx = (v.material.round() as usize).min(7);
            mat_seen[idx] = true;
        }
        assert!(
            mat_seen.iter().all(|&s| s),
            "missing material class: {mat_seen:?}"
        );

        let u = build_frame_uniforms(2.4, 0.48, 0.0, 1.0, 16.0 / 9.0);
        assert_eq!(bytemuck::bytes_of(&u).len(), 352);
    }
}
