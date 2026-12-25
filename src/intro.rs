#![allow(dead_code)]

use crate::lang::{Language, TextKey};
use crate::ui::{
    CHALK_PEBBLE, CHARCOAL_SLATE, CLAY_OCHRE_WARM, DUSTY_UMBER, MUTED_CLAY_OCHRE, OCHRE_STONE,
    Spring, WARM_CREAM, WEATHERED_SANDSTONE,
};
use eframe::{egui, egui_wgpu, wgpu};
use std::time::Duration;

/// Total duration of the startup intro sequence before dissolving completely
/// into the Ochre-Tinted Stone chat canvas (`SPEC.md` Section 5).
pub const INTRO_TOTAL_SECS: f32 = 4.2;
/// Dissolve phase start time (3.3s -> 4.2s smooth crossfade into `#D6CFC2`).
pub const INTRO_DISSOLVE_START_SECS: f32 = 3.3;
/// Sprite animation playback rate (`SPEC.md` Section 5: 12 FPS).
pub const SPRITE_FPS: f32 = 12.0;
/// Number of hand-drawn style pixel-art animation frames in the sprite sheet.
pub const SPRITE_FRAME_COUNT: usize = 12;
pub const SPRITE_FRAME_WIDTH: usize = 96;
pub const SPRITE_FRAME_HEIGHT: usize = 48;
pub const SPRITE_SHEET_WIDTH: usize = SPRITE_FRAME_WIDTH * SPRITE_FRAME_COUNT;
pub const SPRITE_SHEET_HEIGHT: usize = SPRITE_FRAME_HEIGHT;

const OORT_CLOUD_WGSL: &str = r#"
struct Uniforms {
    time_secs: f32,
    progress: f32,
    dissolve: f32,
    intensity: f32,
    aspect: f32,
    _pad0: f32,
    _pad1: f32,
    _pad2: f32,
};

@group(0) @binding(0)
var<uniform> u: Uniforms;

struct VertexOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) ndc: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) vid: u32) -> VertexOut {
    // Full-viewport triangle covering [-1, 1]^2 without vertex buffers.
    var pos = array<vec2<f32>, 3>(
        vec2<f32>(-1.0, -1.0),
        vec2<f32>( 3.0, -1.0),
        vec2<f32>(-1.0,  3.0),
    );
    let p = pos[vid];
    var out: VertexOut;
    out.clip_pos = vec4<f32>(p, 0.0, 1.0);
    out.ndc = p;
    return out;
}

fn hash21(p: vec2<f32>) -> f32 {
    let h = dot(p, vec2<f32>(127.1, 311.7));
    return fract(sin(h) * 43758.5453123);
}

fn hash22(p: vec2<f32>) -> vec2<f32> {
    let n = vec2<f32>(
        dot(p, vec2<f32>(127.1, 311.7)),
        dot(p, vec2<f32>(269.5, 183.3)),
    );
    return fract(sin(n) * 43758.5453123);
}

@fragment
fn fs_main(in: VertexOut) -> @location(0) vec4<f32> {
    let uv = vec2<f32>(in.ndc.x * u.aspect, in.ndc.y);
    let r = length(uv);

    // Deep outer-solar-system slate dusk warming toward ochre nebular dust.
    let night_deep = vec3<f32>(0.095, 0.092, 0.105);
    let dusk_warm = vec3<f32>(0.215, 0.185, 0.155);
    let ochre_stone = vec3<f32>(0.839, 0.812, 0.761); // #D6CFC2
    let chalk_ice = vec3<f32>(0.918, 0.898, 0.863);   // #EAE5DC
    let clay_glow = vec3<f32>(0.639, 0.553, 0.420);   // #A38D6B

    let radial_warmth = smoothstep(1.45, 0.05, r);
    var col = mix(night_deep, dusk_warm, radial_warmth * 0.85);

    // Gentle orbital nebula band across the Oort shell.
    let swirl = sin(uv.x * 2.1 - uv.y * 1.6 + u.time_secs * 0.35 * u.intensity);
    let dust_band = exp(-abs(uv.y * 1.5 + swirl * 0.22) * 2.4);
    col = col + clay_glow * (dust_band * 0.18);

    // 3D procedural Oort Cloud fly-through: 7 depth shells streaming past the camera.
    let fly_speed = 0.42 * u.intensity;
    for (var layer: i32 = 0; layer < 7; layer = layer + 1) {
        let fl = f32(layer);
        let depth = fract(fl * 0.142857 + 0.11 - u.time_secs * fly_speed);
        let perspective = mix(0.45, 3.8, depth);
        let grid_scale = 7.5 + fl * 1.7;
        let plane = uv * perspective * grid_scale + vec2<f32>(fl * 13.7, fl * 7.3);

        let cell = floor(plane);
        let local = fract(plane) - vec2<f32>(0.5, 0.5);
        let jitter = (hash22(cell) - vec2<f32>(0.5, 0.5)) * 0.68;
        let delta = local - jitter;
        let dist = length(delta);

        let seed = hash21(cell + vec2<f32>(fl * 3.1, fl * 5.9));
        let radius = mix(0.028, 0.095, seed) * (1.0 - depth * 0.35);
        let body = smoothstep(radius, radius * 0.25, dist);
        let coma = exp(-dist * 15.0) * 0.28;

        // Fade near camera clipping plane and far horizon smoothly.
        let fade = smoothstep(0.02, 0.22, depth) * smoothstep(0.99, 0.72, depth);
        let tint = mix(chalk_ice, clay_glow, fract(seed * 3.7));
        col = col + tint * ((body + coma) * fade * 0.52);
    }

    // Distant solar pinpoint at the center of the Oort shell.
    let sun = exp(-r * 6.5) * 0.26;
    col = col + chalk_ice * sun;

    // Smoothly dissolve the entire 3D canvas into Ochre-Tinted Stone (#D6CFC2).
    let d = clamp(u.dissolve, 0.0, 1.0);
    let final_rgb = mix(col, ochre_stone, d);
    return vec4<f32>(final_rgb, 1.0 - d * 0.02);
}
"#;

#[repr(C)]
#[derive(Clone, Copy)]
struct OortCloudUniforms {
    time_secs: f32,
    progress: f32,
    dissolve: f32,
    intensity: f32,
    aspect: f32,
    _pad: [f32; 3],
}

impl OortCloudUniforms {
    fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&self.time_secs.to_ne_bytes());
        out[4..8].copy_from_slice(&self.progress.to_ne_bytes());
        out[8..12].copy_from_slice(&self.dissolve.to_ne_bytes());
        out[12..16].copy_from_slice(&self.intensity.to_ne_bytes());
        out[16..20].copy_from_slice(&self.aspect.to_ne_bytes());
        out
    }
}

/// GPU pipeline and uniform buffer stored inside `egui_wgpu::Renderer::callback_resources`
/// exclusively while the startup intro is active, and removed immediately afterward.
struct OortCloudGpuPipeline {
    pipeline: wgpu::RenderPipeline,
    bind_group: wgpu::BindGroup,
    uniform_buffer: wgpu::Buffer,
}

impl OortCloudGpuPipeline {
    fn new(device: &wgpu::Device, target_format: wgpu::TextureFormat) -> Self {
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("oort.intro.cloud.wgsl"),
            source: wgpu::ShaderSource::Wgsl(OORT_CLOUD_WGSL.into()),
        });

        let uniform_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("oort.intro.uniforms"),
            size: 32,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("oort.intro.bgl"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::FRAGMENT,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            }],
        });

        let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("oort.intro.bg"),
            layout: &bind_group_layout,
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: uniform_buffer.as_entire_binding(),
            }],
        });

        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("oort.intro.layout"),
            bind_group_layouts: &[Some(&bind_group_layout)],
            immediate_size: 0,
        });

        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("oort.intro.pipeline"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vs_main"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[],
            },
            fragment: Some(wgpu::FragmentState {
                module: &shader,
                entry_point: Some("fs_main"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[Some(wgpu::ColorTargetState {
                    format: target_format,
                    blend: Some(wgpu::BlendState::ALPHA_BLENDING),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
            }),
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleList,
                strip_index_format: None,
                front_face: wgpu::FrontFace::Ccw,
                cull_mode: None,
                unclipped_depth: false,
                polygon_mode: wgpu::PolygonMode::Fill,
                conservative: false,
            },
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        Self {
            pipeline,
            bind_group,
            uniform_buffer,
        }
    }
}

struct OortCloudPaintCallback {
    uniforms: OortCloudUniforms,
    target_format: wgpu::TextureFormat,
}

impl egui_wgpu::CallbackTrait for OortCloudPaintCallback {
    fn prepare(
        &self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        _screen_descriptor: &egui_wgpu::ScreenDescriptor,
        _egui_encoder: &mut wgpu::CommandEncoder,
        callback_resources: &mut egui_wgpu::CallbackResources,
    ) -> Vec<wgpu::CommandBuffer> {
        if callback_resources.get::<OortCloudGpuPipeline>().is_none() {
            callback_resources.insert(OortCloudGpuPipeline::new(device, self.target_format));
        }
        if let Some(gpu) = callback_resources.get::<OortCloudGpuPipeline>() {
            queue.write_buffer(&gpu.uniform_buffer, 0, &self.uniforms.to_bytes());
        }
        Vec::new()
    }

    fn paint(
        &self,
        _info: egui::PaintCallbackInfo,
        render_pass: &mut wgpu::RenderPass<'static>,
        callback_resources: &egui_wgpu::CallbackResources,
    ) {
        if let Some(gpu) = callback_resources.get::<OortCloudGpuPipeline>() {
            render_pass.set_pipeline(&gpu.pipeline);
            render_pass.set_bind_group(0, &gpu.bind_group, &[]);
            render_pass.draw(0..3, 0..1);
        }
    }
}

struct ActiveIntroAssets {
    elapsed_secs: f32,
    sprite_texture: Option<egui::TextureHandle>,
    tile_springs: Vec<Spring>,
    tiles_language: Option<Language>,
    gpu_registered: bool,
}

/// Bus 5 — Startup 3D Oort Cloud + 12 FPS Spacesuit Friends Sprite Intro (`SPEC.md` Section 5).
///
/// - Skips immediately when `animation_intensity == 0` for zero GPU/battery drain.
/// - Plays a 3D procedural `wgpu` Oort Cloud fly-through behind a 12 FPS transparent hand-drawn
///   style sprite sheet of two friends in spacesuits assembling rounded stone/ochre tiles spelling
///   `"Privacy is natural."` in the user's active language (`en` / `es` / `zh`).
/// - Dissolves smoothly into `#D6CFC2` (`OCHRE_STONE`) and drops all GPU pipelines, uniform buffers,
///   sprite textures, and tile vectors immediately upon completion.
pub struct StartupIntro {
    active: Option<ActiveIntroAssets>,
}

impl StartupIntro {
    /// Creates the startup intro controller; immediately skips and allocates zero
    /// sprite/GPU assets when `animation_intensity == 0`.
    pub fn new(animation_intensity: u8) -> Self {
        if animation_intensity == 0 {
            return Self { active: None };
        }
        Self {
            active: Some(ActiveIntroAssets {
                elapsed_secs: 0.0,
                sprite_texture: None,
                tile_springs: Vec::new(),
                tiles_language: None,
                gpu_registered: false,
            }),
        }
    }

    /// Returns `true` while the intro sequence is still playing.
    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    /// Returns `true` once all intro GPU/RAM resources have been freed.
    pub fn resources_freed(&self) -> bool {
        self.active.is_none()
    }

    /// Immediately finishes the intro and releases all GPU pipelines, textures, and RAM buffers.
    pub fn skip_and_free(&mut self, render_state: Option<&egui_wgpu::RenderState>) {
        if let Some(assets) = self.active.take()
            && assets.gpu_registered
            && let Some(rs) = render_state
        {
            rs.renderer
                .write()
                .callback_resources
                .remove::<OortCloudGpuPipeline>();
        }
    }

    /// Advances the intro clock by `dt_secs` at `animation_intensity` (`0..=100`).
    /// Automatically frees CPU state if intensity drops to `0` or elapsed reaches `INTRO_TOTAL_SECS`.
    /// Returns `(still_active, dissolve_alpha)`.
    pub fn advance_clock(&mut self, dt_secs: f32, animation_intensity: u8) -> (bool, f32) {
        if animation_intensity == 0 {
            self.active = None;
            return (false, 1.0);
        }
        let Some(ref mut assets) = self.active else {
            return (false, 1.0);
        };

        let clamped_dt = dt_secs.clamp(0.0, 0.1);
        let speed_scale = 0.65 + 0.35 * (f32::from(animation_intensity) / 100.0);
        assets.elapsed_secs += clamped_dt * speed_scale;

        if assets.elapsed_secs >= INTRO_TOTAL_SECS {
            return (false, 1.0);
        }
        let dissolve = compute_dissolve(assets.elapsed_secs);
        (true, dissolve)
    }

    /// Renders the layered 3D Oort Cloud + 12 FPS spacesuit sprite + localized stone tile
    /// intro. Returns `true` while active; once finished (or skipped by click/Escape/0%),
    /// removes all GPU & texture resources and returns `false`.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        render_state: Option<&egui_wgpu::RenderState>,
        language: Language,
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
        let tiles = tagline_tiles(language);

        let Some(ref mut assets) = self.active else {
            return false;
        };

        // Lazily upload the transparent 12-frame pixel-art sprite sheet once; dropping
        // `TextureHandle` in `skip_and_free` automatically frees the GPU texture in egui.
        if assets.sprite_texture.is_none() {
            let sheet = generate_spacesuit_friends_spritesheet();
            let handle =
                ui.ctx()
                    .load_texture("oort.intro.sprites", sheet, egui::TextureOptions::NEAREST);
            assets.sprite_texture = Some(handle);
        }

        if assets.tiles_language != Some(language) || assets.tile_springs.len() != tiles.len() {
            assets.tile_springs = (0..tiles.len())
                .map(|_| Spring::from_to(0.0, 0.0))
                .collect();
            assets.tiles_language = Some(language);
        }

        // Reveal tiles sequentially across [0.35s .. 2.75s] with damped Hooke's Law spring bounce.
        let assembly_window = 2.4_f32;
        let count = tiles.len().max(1);
        for (idx, spring) in assets.tile_springs.iter_mut().enumerate() {
            let trigger_t = 0.35 + (idx as f32 / count as f32) * assembly_window;
            spring.target = if assets.elapsed_secs >= trigger_t {
                1.0
            } else {
                0.0
            };
            let _ = spring.step(dt.max(0.016), intensity);
        }

        let elapsed = assets.elapsed_secs;
        let progress = (elapsed / INTRO_TOTAL_SECS).clamp(0.0, 1.0);
        let frame_idx = sprite_frame_index(elapsed);
        let sprite_tex_id = assets.sprite_texture.as_ref().map(egui::TextureHandle::id);
        let spring_positions: Vec<f32> = assets.tile_springs.iter().map(|s| s.position).collect();

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(OCHRE_STONE))
            .show(ui, |ui| {
                let rect = ui.max_rect();
                let painter = ui.painter_at(rect);

                // Layer 1: 3D procedural Oort Cloud fly-through shader via `egui_wgpu::Callback`.
                if let Some(rs) = render_state {
                    if let Some(ref mut a) = self.active {
                        a.gpu_registered = true;
                    }
                    let aspect = (rect.width() / rect.height().max(1.0)).max(0.2);
                    let cb = egui_wgpu::Callback::new_paint_callback(
                        rect,
                        OortCloudPaintCallback {
                            uniforms: OortCloudUniforms {
                                time_secs: elapsed,
                                progress,
                                dissolve,
                                intensity,
                                aspect,
                                _pad: [0.0; 3],
                            },
                            target_format: rs.target_format,
                        },
                    );
                    painter.add(cb);
                } else {
                    // Pure-CPU fallback background if a non-wgpu test harness invokes `show`.
                    painter.rect_filled(rect, 0.0, CHARCOAL_SLATE);
                }

                let content_alpha = (1.0 - dissolve).clamp(0.0, 1.0);
                if content_alpha > 0.01 {
                    // Layer 2: 12 FPS transparent hand-drawn sprite sheet of friends in spacesuits.
                    if let Some(tex_id) = sprite_tex_id {
                        let scale = (rect.width().min(rect.height()) / 210.0).clamp(2.2, 4.0);
                        let sprite_size = egui::vec2(
                            SPRITE_FRAME_WIDTH as f32 * scale,
                            SPRITE_FRAME_HEIGHT as f32 * scale,
                        );
                        let bob = (elapsed * 2.6).sin() * 4.0 * intensity;
                        let sprite_center =
                            egui::pos2(rect.center().x, rect.center().y - 42.0 + bob);
                        let sprite_rect = egui::Rect::from_center_size(sprite_center, sprite_size);

                        let u0 = frame_idx as f32 / SPRITE_FRAME_COUNT as f32;
                        let u1 = (frame_idx + 1) as f32 / SPRITE_FRAME_COUNT as f32;
                        let uv = egui::Rect::from_min_max(egui::pos2(u0, 0.0), egui::pos2(u1, 1.0));
                        let tint =
                            egui::Color32::from_white_alpha((content_alpha * 255.0).round() as u8);
                        painter.image(tex_id, sprite_rect, uv, tint);
                    }

                    // Layer 3: Rounded stone/ochre tiles spelling "Privacy is natural." in active language.
                    paint_assembled_stone_tiles(
                        &painter,
                        rect,
                        &tiles,
                        &spring_positions,
                        content_alpha,
                    );

                    // Subtle skip hint in muted sandstone at bottom edge.
                    let hint_color = with_opacity(WEATHERED_SANDSTONE, content_alpha * 0.72);
                    painter.text(
                        egui::pos2(rect.center().x, rect.bottom() - 24.0),
                        egui::Align2::CENTER_CENTER,
                        language.text(TextKey::IntroSkipHint),
                        egui::FontId::proportional(12.0),
                        hint_color,
                    );
                }
            });

        // Cap repaint cadence cleanly (~60 Hz for 3D fly-through while sprite steps at 12 FPS).
        ui.ctx().request_repaint_after(Duration::from_millis(16));
        true
    }
}

/// Computes the 12 FPS sprite frame index (`0..SPRITE_FRAME_COUNT`) for `elapsed_secs`.
pub fn sprite_frame_index(elapsed_secs: f32) -> usize {
    let total_frames = (elapsed_secs.max(0.0) * SPRITE_FPS).floor() as usize;
    total_frames % SPRITE_FRAME_COUNT
}

/// Smooth cubic Hermite dissolve factor (`0.0` before `INTRO_DISSOLVE_START_SECS`, `1.0` at `INTRO_TOTAL_SECS`).
pub fn compute_dissolve(elapsed_secs: f32) -> f32 {
    let span = (INTRO_TOTAL_SECS - INTRO_DISSOLVE_START_SECS).max(0.001);
    let t = ((elapsed_secs - INTRO_DISSOLVE_START_SECS) / span).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// Splits the active language's `"Privacy is natural."` tagline into balanced stone tiles
/// (word tiles for English/Spanish; individual character tiles for Mandarin Chinese).
pub fn tagline_tiles(language: Language) -> Vec<&'static str> {
    match language {
        Language::En => vec!["Privacy", "is", "natural."],
        Language::Es => vec!["La", "privacidad", "es", "natural."],
        Language::Zh => vec!["隐", "私", "是", "自", "然", "的", "。"],
    }
}

fn paint_assembled_stone_tiles(
    painter: &egui::Painter,
    viewport: egui::Rect,
    tiles: &[&str],
    springs: &[f32],
    alpha: f32,
) {
    let font = egui::FontId::proportional(20.0);
    let pad_x = 16.0_f32;
    let tile_h = 42.0_f32;
    let gap = 10.0_f32;

    let mut galleys = Vec::with_capacity(tiles.len());
    let mut widths = Vec::with_capacity(tiles.len());
    for label in tiles {
        let galley = painter.layout_no_wrap((*label).to_owned(), font.clone(), CHARCOAL_SLATE);
        let w = (galley.size().x + pad_x * 2.0).max(44.0);
        widths.push(w);
        galleys.push(galley);
    }

    let total_w: f32 = widths.iter().sum::<f32>() + gap * (tiles.len().saturating_sub(1) as f32);
    let mut cursor_x = viewport.center().x - total_w * 0.5;
    let base_y = viewport.center().y + 58.0;

    for (idx, galley) in galleys.into_iter().enumerate() {
        let w = widths[idx];
        let s = springs.get(idx).copied().unwrap_or(1.0);
        let tile_alpha = (s.clamp(0.0, 1.0) * alpha).clamp(0.0, 1.0);
        if tile_alpha > 0.02 {
            // Spring lift from below with warm tactile overshoot.
            let y_offset = (1.0 - s) * 26.0;
            let tile_rect = egui::Rect::from_min_size(
                egui::pos2(cursor_x, base_y + y_offset),
                egui::vec2(w, tile_h),
            );

            let is_accent = idx + 1 == tiles.len();
            let base_fill = if is_accent {
                MUTED_CLAY_OCHRE
            } else {
                CHALK_PEBBLE
            };
            let border_color = if is_accent {
                CLAY_OCHRE_WARM
            } else {
                WEATHERED_SANDSTONE
            };
            let text_color = if is_accent {
                WARM_CREAM
            } else {
                CHARCOAL_SLATE
            };

            painter.rect(
                tile_rect,
                egui::CornerRadius::same(13),
                with_opacity(base_fill, tile_alpha),
                egui::Stroke::new(1.5, with_opacity(border_color, tile_alpha)),
                egui::StrokeKind::Inside,
            );

            let text_pos = egui::pos2(
                tile_rect.center().x - galley.size().x * 0.5,
                tile_rect.center().y - galley.size().y * 0.5,
            );
            painter.galley(text_pos, galley, with_opacity(text_color, tile_alpha));
        }
        cursor_x += w + gap;
    }
}

fn with_opacity(c: egui::Color32, alpha: f32) -> egui::Color32 {
    let a = (f32::from(c.a()) * alpha.clamp(0.0, 1.0)).round() as u8;
    egui::Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

/// Procedurally rasterizes a transparent `1152x48` (`12` frames of `96x48` at 12 FPS)
/// storybook hand-drawn style sprite sheet depicting two friends in rounded cream spacesuits
/// floating side-by-side and lifting warm ochre stone tiles into place.
pub fn generate_spacesuit_friends_spritesheet() -> egui::ColorImage {
    let mut img = egui::ColorImage::filled(
        [SPRITE_SHEET_WIDTH, SPRITE_SHEET_HEIGHT],
        egui::Color32::TRANSPARENT,
    );

    for frame in 0..SPRITE_FRAME_COUNT {
        let ox = frame * SPRITE_FRAME_WIDTH;
        let phase = (frame as f32 / SPRITE_FRAME_COUNT as f32) * std::f32::consts::TAU;
        let bob_left = (phase.sin() * 2.0).round() as i32;
        let bob_right = ((phase + 1.9).sin() * 2.0).round() as i32;
        let arm_lift = ((phase.cos() * 2.5).round() as i32).clamp(-2, 3);

        // Soft floating tether cord connecting the two spacesuit friends.
        draw_tether_arc(&mut img, ox, 30, 26 + bob_left, 66, 26 + bob_right);

        // Left spacesuit friend (sage visor reflection, warm chalk suit, ochre backpack).
        draw_astronaut(
            &mut img,
            ox as i32 + 25,
            23 + bob_left,
            true,
            arm_lift,
            frame % 4 == 0,
        );

        // Right spacesuit friend (facing inward, collaboratively lifting the center stone tile).
        draw_astronaut(
            &mut img,
            ox as i32 + 71,
            23 + bob_right,
            false,
            -arm_lift,
            (frame + 2) % 4 == 0,
        );

        // Shared rounded Ochre-Tinted Stone tile hovering between the two friends.
        let tile_y = 20 + ((bob_left + bob_right) / 2) - (arm_lift.abs() / 2);
        draw_rounded_stone_tile(&mut img, ox as i32 + 48, tile_y, frame);
    }

    img
}

fn draw_astronaut(
    img: &mut egui::ColorImage,
    cx: i32,
    cy: i32,
    facing_right: bool,
    arm_lift: i32,
    thruster_puff: bool,
) {
    let dir = if facing_right { 1 } else { -1 };
    let outline = CHARCOAL_SLATE;
    let suit = WARM_CREAM;
    let shade = WEATHERED_SANDSTONE;
    let pack = MUTED_CLAY_OCHRE;
    let visor = egui::Color32::from_rgb(0x4C, 0x66, 0x58); // Deep sage-tinted glass
    let glint = CHALK_PEBBLE;

    // Life-support backpack (behind torso).
    fill_round_rect(img, cx - dir * 7 - 3, cy - 3, 6, 11, 2, outline);
    fill_round_rect(img, cx - dir * 7 - 2, cy - 2, 4, 9, 1, pack);

    // Gentle spacesuit maneuvering puff (12 FPS hand-drawn twinkle).
    if thruster_puff {
        plot(img, cx - dir * 12, cy + 5, CHALK_PEBBLE);
        plot(img, cx - dir * 13, cy + 4, WEATHERED_SANDSTONE);
        plot(img, cx - dir * 13, cy + 6, WEATHERED_SANDSTONE);
    }

    // Rounded spacesuit helmet (hand-inked charcoal outline + warm cream shell).
    fill_circle(img, cx, cy - 9, 8, outline);
    fill_circle(img, cx, cy - 9, 6, suit);
    fill_round_rect(
        img,
        if facing_right { cx - 1 } else { cx - 5 },
        cy - 12,
        6,
        5,
        2,
        visor,
    );
    // Visor starlight reflection dot.
    plot(img, cx + dir * 2, cy - 11, glint);

    // Torso.
    fill_round_rect(img, cx - 5, cy - 2, 10, 11, 3, outline);
    fill_round_rect(img, cx - 4, cy - 1, 8, 9, 2, suit);
    // Chest ochre emblem stripe.
    fill_round_rect(img, cx - 2, cy + 1, 4, 3, 1, CLAY_OCHRE_WARM);

    // Boots kicking softly in zero-g.
    fill_round_rect(img, cx - 4, cy + 8, 4, 5, 1, outline);
    fill_round_rect(img, cx - 3, cy + 8, 2, 4, 1, shade);
    fill_round_rect(img, cx + 1, cy + 9 - (arm_lift / 2), 4, 5, 1, outline);
    fill_round_rect(img, cx + 2, cy + 9 - (arm_lift / 2), 2, 4, 1, shade);

    // Reaching arm guiding the shared stone tile.
    let hand_x = cx + dir * 9;
    let hand_y = cy - 1 - arm_lift;
    draw_thick_segment(img, cx + dir * 4, cy + 1, hand_x, hand_y, outline, suit);
    fill_circle(img, hand_x, hand_y, 2, pack);
}

fn draw_rounded_stone_tile(img: &mut egui::ColorImage, cx: i32, cy: i32, frame: usize) {
    fill_round_rect(img, cx - 9, cy - 7, 18, 14, 4, CHARCOAL_SLATE);
    fill_round_rect(img, cx - 8, cy - 6, 16, 12, 3, OCHRE_STONE);
    fill_round_rect(img, cx - 7, cy - 5, 14, 4, 2, CHALK_PEBBLE);

    // Carved four-column Pantheon motif etched into the stone tile.
    for col_x in [-4, -1, 2, 5] {
        for dy in -1..=3 {
            plot(img, cx + col_x, cy + dy, MUTED_CLAY_OCHRE);
        }
    }

    // Subtle warm sparkle when the tile clicks into alignment on beat frames.
    if frame == 5 || frame == 11 {
        plot(img, cx, cy - 10, WARM_CREAM);
        plot(img, cx - 11, cy - 6, CLAY_OCHRE_WARM);
        plot(img, cx + 11, cy - 6, CLAY_OCHRE_WARM);
    }
}

fn draw_tether_arc(img: &mut egui::ColorImage, ox: usize, x0: i32, y0: i32, x1: i32, y1: i32) {
    let steps = 28;
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let x = x0 as f32 + (x1 - x0) as f32 * t;
        let sag = (t * std::f32::consts::PI).sin() * 6.5;
        let y = y0 as f32 + (y1 - y0) as f32 * t + sag;
        plot(
            img,
            ox as i32 + x.round() as i32,
            y.round() as i32,
            DUSTY_UMBER,
        );
    }
}

fn draw_thick_segment(
    img: &mut egui::ColorImage,
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    border: egui::Color32,
    inner: egui::Color32,
) {
    let steps = (x1 - x0).abs().max((y1 - y0).abs()).max(1);
    for i in 0..=steps {
        let x = x0 + (x1 - x0) * i / steps;
        let y = y0 + (y1 - y0) * i / steps;
        fill_circle(img, x, y, 2, border);
    }
    for i in 0..=steps {
        let x = x0 + (x1 - x0) * i / steps;
        let y = y0 + (y1 - y0) * i / steps;
        plot(img, x, y, inner);
    }
}

fn fill_circle(img: &mut egui::ColorImage, cx: i32, cy: i32, radius: i32, color: egui::Color32) {
    let r2 = radius * radius;
    for dy in -radius..=radius {
        for dx in -radius..=radius {
            if dx * dx + dy * dy <= r2 {
                plot(img, cx + dx, cy + dy, color);
            }
        }
    }
}

fn fill_round_rect(
    img: &mut egui::ColorImage,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    r: i32,
    color: egui::Color32,
) {
    for py in y..(y + h) {
        for px in x..(x + w) {
            let dx = if px < x + r {
                (x + r) - px
            } else if px >= x + w - r {
                px - (x + w - r - 1)
            } else {
                0
            };
            let dy = if py < y + r {
                (y + r) - py
            } else if py >= y + h - r {
                py - (y + h - r - 1)
            } else {
                0
            };
            if dx * dx + dy * dy <= r * r {
                plot(img, px, py, color);
            }
        }
    }
}

fn plot(img: &mut egui::ColorImage, x: i32, y: i32, color: egui::Color32) {
    if x < 0 || y < 0 {
        return;
    }
    let (ux, uy) = (x as usize, y as usize);
    let width = img.width();
    let height = img.height();
    if ux < width && uy < height {
        img.pixels_mut()[uy * width + ux] = color;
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
    fn sprite_sheet_runs_at_12_fps_with_transparent_background_and_localized_tiles() {
        let sheet = generate_spacesuit_friends_spritesheet();
        assert_eq!(
            sheet.resolution(),
            [SPRITE_SHEET_WIDTH, SPRITE_SHEET_HEIGHT]
        );
        // Corner pixel stays transparent while astronaut pixels are opaque.
        assert_eq!(sheet.pixels()[0], egui::Color32::TRANSPARENT);
        assert!(sheet.pixels().iter().any(|p| p.a() == 255));

        assert_eq!(sprite_frame_index(0.0), 0);
        assert_eq!(sprite_frame_index(1.0 / 12.0 + 0.001), 1);
        assert_eq!(sprite_frame_index(11.0 / 12.0 + 0.001), 11);
        assert_eq!(sprite_frame_index(1.0 + 0.001), 0);

        for lang in Language::ALL {
            assert!(!tagline_tiles(lang).is_empty());
        }
    }

    #[test]
    fn intro_timeline_dissolves_smoothly_and_completes() {
        let mut intro = StartupIntro::new(100);
        assert_eq!(compute_dissolve(0.5), 0.0);
        assert!(compute_dissolve(3.75) > 0.2 && compute_dissolve(3.75) < 0.8);
        assert_eq!(compute_dissolve(INTRO_TOTAL_SECS), 1.0);

        let mut finished = false;
        for _ in 0..80 {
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
}
