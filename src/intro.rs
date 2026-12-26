#![allow(dead_code)]

use crate::lang::Language;
use crate::ui::OCHRE_STONE;
use eframe::{egui, egui_wgpu, wgpu};
use std::time::Duration;

/// Total duration of the serene nighttime mangrove river startup animation.
pub const INTRO_TOTAL_SECS: f32 = 5.0;
/// Smooth fade-out window (`4.0s -> 5.0s`) into the Ochre-Tinted Stone GUI canvas.
pub const INTRO_DISSOLVE_START_SECS: f32 = 4.0;
/// Maximum offscreen render dimension to keep medium performance smooth on laptops.
const MAX_OFFSCREEN_WIDTH: u32 = 2560;
const MAX_OFFSCREEN_HEIGHT: u32 = 1440;
const UNIFORM_BYTE_SIZE: usize = 208;
const VERTEX_STRIDE_BYTES: u64 = 40;

const SKY_WGSL: &str = r#"
struct Uniforms {
    view_proj: mat4x4<f32>,
    cam_pos_time: vec4<f32>,
    cam_right: vec4<f32>,
    cam_up: vec4<f32>,
    cam_forward: vec4<f32>,
    params: vec4<f32>,
    lights: array<vec4<f32>, 4>,
};

@group(0) @binding(0)
var<uniform> u: Uniforms;

struct VertexOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) ndc: vec2<f32>,
};

@vertex
fn vs_sky(@builtin(vertex_index) vid: u32) -> VertexOut {
    var pos = array<vec2<f32>, 3>(
        vec2<f32>(-1.0, -1.0),
        vec2<f32>( 3.0, -1.0),
        vec2<f32>(-1.0,  3.0),
    );
    let p = pos[vid];
    var out: VertexOut;
    out.clip_pos = vec4<f32>(p, 0.9999, 1.0);
    out.ndc = p;
    return out;
}

fn hash31(p: vec3<f32>) -> f32 {
    var q = fract(p * 0.1031);
    q = q + dot(q, q.yzx + 33.33);
    return fract((q.x + q.y) * q.z);
}

fn star_layer(dir: vec3<f32>, scale: f32, threshold: f32, time_secs: f32, intensity: f32) -> vec3<f32> {
    let p = dir * scale;
    let cell = floor(p);
    let f = fract(p) - vec3<f32>(0.5);
    let rnd = hash31(cell);
    if (rnd < threshold) {
        return vec3<f32>(0.0);
    }
    let jitter = vec3<f32>(
        hash31(cell + vec3<f32>(11.3, 4.7, 2.1)),
        hash31(cell + vec3<f32>(3.9, 17.1, 8.3)),
        hash31(cell + vec3<f32>(6.7, 1.9, 13.7)),
    ) - vec3<f32>(0.5);
    let d = length(f - jitter * 0.55);
    let size = mix(0.055, 0.145, hash31(cell + vec3<f32>(21.0, 9.0, 5.0)));
    let core = smoothstep(size, size * 0.12, d);
    let twinkle = 0.72 + 0.28 * sin(time_secs * (1.8 + rnd * 3.5) * intensity + rnd * 47.0);
    let temp = hash31(cell + vec3<f32>(5.5, 29.3, 14.1));
    let tint = mix(vec3<f32>(0.76, 0.86, 1.0), vec3<f32>(1.0, 0.91, 0.76), temp);
    return tint * (core * twinkle * (0.65 + (rnd - threshold) * 14.0));
}

@fragment
fn fs_sky(in: VertexOut) -> @location(0) vec4<f32> {
    let tan_half_fov = u.cam_right.w;
    let aspect = u.cam_up.w;
    let time_secs = u.cam_pos_time.w;
    let intensity = u.cam_forward.w;

    let ray = normalize(
        u.cam_forward.xyz
        + u.cam_right.xyz * (in.ndc.x * aspect * tan_half_fov)
        + u.cam_up.xyz * (in.ndc.y * tan_half_fov)
    );

    let elev = clamp(ray.y, -0.2, 1.0);
    let zenith = vec3<f32>(0.010, 0.018, 0.042);
    let mid_sky = vec3<f32>(0.024, 0.044, 0.088);
    let horizon = vec3<f32>(0.048, 0.072, 0.105);

    var sky = mix(horizon, mid_sky, smoothstep(-0.02, 0.28, elev));
    sky = mix(sky, zenith, smoothstep(0.22, 0.88, elev));

    // Soft Milky Way band arching quietly across the night sky.
    let band_coord = ray.x * 0.62 + ray.y * 0.38 - ray.z * 0.42;
    let band = exp(-band_coord * band_coord * 14.0) * smoothstep(-0.02, 0.25, elev);
    let dust = 0.65 + 0.35 * sin(ray.x * 9.0 + ray.z * 7.5 + sin(ray.y * 12.0));
    sky = sky + vec3<f32>(0.045, 0.058, 0.095) * (band * dust * 0.72);

    // Subtle wispy moonlit high clouds drifting slowly.
    let cloud_uv = ray.xz / max(ray.y + 0.18, 0.16);
    let c1 = sin(cloud_uv.x * 1.1 + time_secs * 0.025 * intensity) * cos(cloud_uv.y * 0.9);
    let c2 = sin(cloud_uv.x * 2.3 - cloud_uv.y * 1.7 + 1.4);
    let cloud = smoothstep(0.32, 0.92, c1 * 0.6 + c2 * 0.4) * smoothstep(0.02, 0.22, elev);
    sky = mix(sky, vec3<f32>(0.055, 0.075, 0.112), cloud * 0.28);

    // Three layered crisp procedural starfields.
    let star_mask = smoothstep(-0.01, 0.16, elev) * (1.0 - cloud * 0.55);
    var stars = star_layer(ray, 52.0, 0.972, time_secs, intensity) * 1.15;
    stars = stars + star_layer(ray, 96.0, 0.978, time_secs + 13.0, intensity) * 0.85;
    stars = stars + star_layer(ray, 155.0, 0.985, time_secs + 29.0, intensity) * 0.55;
    sky = sky + stars * star_mask;

    // Gentle silver-blue moonlight glow low off to the upper-left behind the canopy.
    let moon_dir = normalize(vec3<f32>(-0.42, 0.34, -0.84));
    let moon_dot = max(dot(ray, moon_dir), 0.0);
    let moon_disc = smoothstep(0.9991, 0.9996, moon_dot);
    let moon_halo = pow(moon_dot, 36.0) * 0.22 + pow(moon_dot, 6.0) * 0.06;
    sky = sky + vec3<f32>(0.76, 0.84, 0.96) * moon_halo + vec3<f32>(0.96, 0.97, 1.0) * moon_disc * 1.2;

    return vec4<f32>(sky, 1.0);
}
"#;

const WORLD_WGSL: &str = r#"
struct Uniforms {
    view_proj: mat4x4<f32>,
    cam_pos_time: vec4<f32>,
    cam_right: vec4<f32>,
    cam_up: vec4<f32>,
    cam_forward: vec4<f32>,
    params: vec4<f32>,
    lights: array<vec4<f32>, 4>,
};

@group(0) @binding(0)
var<uniform> u: Uniforms;

struct VertexIn {
    @location(0) pos: vec3<f32>,
    @location(1) normal: vec3<f32>,
    @location(2) color: vec3<f32>,
    @location(3) material: f32,
};

struct VertexOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) world_pos: vec3<f32>,
    @location(1) world_normal: vec3<f32>,
    @location(2) color: vec3<f32>,
    @location(3) material: f32,
};

@vertex
fn vs_world(in: VertexIn) -> VertexOut {
    let t = u.cam_pos_time.w * u.cam_forward.w;
    var p = in.pos;
    var n = normalize(in.normal);

    if (in.material > 0.5 && in.material < 1.5) {
        // Serene slow river swells and gentle capillary ripples.
        let w1 = sin(p.x * 0.58 + p.z * 0.34 + t * 0.95) * 0.042;
        let w2 = cos(p.x * 0.92 - p.z * 0.71 + t * 1.35) * 0.024;
        p.y = p.y + w1 + w2;
    } else if (in.material > 2.5) {
        // Animated flickering torch flame sway & subtle stretch.
        let phase = p.x * 3.1 + p.z * 2.7;
        let height_hint = fract(p.y * 0.5);
        p.x = p.x + sin(t * 7.8 + phase) * 0.045 * height_hint;
        p.z = p.z + cos(t * 6.4 + phase * 1.3) * 0.035 * height_hint;
        p.y = p.y + sin(t * 11.2 + phase) * 0.03;
    }

    var out: VertexOut;
    out.clip_pos = u.view_proj * vec4<f32>(p, 1.0);
    out.world_pos = p;
    out.world_normal = n;
    out.color = in.color;
    out.material = in.material;
    return out;
}

fn water_wave_normal(xz: vec2<f32>, t: f32) -> vec3<f32> {
    let dx = cos(xz.x * 0.75 + xz.y * 0.42 + t * 1.1) * 0.065
        + cos(xz.x * 1.85 - xz.y * 1.35 + t * 1.9) * 0.038
        + cos(xz.x * 3.4 + xz.y * 2.6 - t * 2.4) * 0.020;
    let dz = sin(xz.x * 0.45 - xz.y * 0.88 + t * 1.05) * 0.065
        + sin(xz.x * 1.45 + xz.y * 2.05 - t * 1.75) * 0.034
        + sin(xz.x * 2.9 - xz.y * 3.7 + t * 2.2) * 0.018;
    return normalize(vec3<f32>(-dx, 1.0, -dz));
}

fn aces_tonemap(x: vec3<f32>) -> vec3<f32> {
    let a = 2.51;
    let b = 0.03;
    let c = 2.43;
    let d = 0.59;
    let e = 0.14;
    return clamp((x * (a * x + b)) / (x * (c * x + d) + e), vec3<f32>(0.0), vec3<f32>(1.0));
}

@fragment
fn fs_world(in: VertexOut) -> @location(0) vec4<f32> {
    let cam_pos = u.cam_pos_time.xyz;
    let t = u.cam_pos_time.w * u.cam_forward.w;
    let view_dir = normalize(cam_pos - in.world_pos);
    let dist = length(cam_pos - in.world_pos);
    let fog_color = vec3<f32>(0.036, 0.056, 0.088);
    let fog_amount = 1.0 - exp(-pow(dist * 0.024, 1.55));

    let moon_dir = normalize(vec3<f32>(-0.42, 0.34, -0.84));
    let torch_color = vec3<f32>(1.0, 0.56, 0.20);
    let window_color = vec3<f32>(1.0, 0.78, 0.42);

    // Emissive warm glowing stilt-house windows & porch lantern.
    if (in.material > 1.5 && in.material < 2.5) {
        let pulse = 0.94 + 0.06 * sin(t * 2.4 + in.world_pos.x * 1.7);
        let emissive = in.color * (1.85 * pulse);
        return vec4<f32>(aces_tonemap(mix(emissive, fog_color, fog_amount * 0.35)), 1.0);
    }

    // Emissive flickering torch flames.
    if (in.material > 2.5) {
        let flicker = 0.85 + 0.15 * sin(t * 12.5 + in.world_pos.x * 5.0 + in.world_pos.z * 4.0);
        let core = mix(vec3<f32>(1.0, 0.36, 0.06), vec3<f32>(1.0, 0.92, 0.52), flicker);
        let emissive = core * (2.6 * flicker);
        return vec4<f32>(aces_tonemap(mix(emissive, fog_color, fog_amount * 0.25)), 1.0);
    }

    // Reflective serene night river water.
    if (in.material > 0.5 && in.material < 1.5) {
        let n = water_wave_normal(in.world_pos.xz, t);
        let ndotv = max(dot(n, view_dir), 0.0);
        let fresnel = 0.06 + 0.94 * pow(1.0 - ndotv, 4.0);
        let refl = reflect(-view_dir, n);

        // Reflected starlit sky & subtle Milky Way shimmer.
        let sky_elev = clamp(refl.y, 0.0, 1.0);
        var refl_col = mix(vec3<f32>(0.035, 0.056, 0.088), vec3<f32>(0.012, 0.022, 0.048), sky_elev);
        let moon_spec = pow(max(dot(refl, moon_dir), 0.0), 85.0);
        refl_col = refl_col + vec3<f32>(0.68, 0.78, 0.95) * moon_spec * 0.95;

        // Subtle star glints across ripples.
        let star_cell = floor(refl.xz * 42.0 + in.world_pos.xz * 0.3);
        let star_h = fract(sin(dot(star_cell, vec2<f32>(127.1, 311.7))) * 43758.5453);
        if (star_h > 0.992) {
            let tw = 0.5 + 0.5 * sin(t * 3.8 + star_h * 90.0);
            refl_col = refl_col + vec3<f32>(0.85, 0.90, 1.0) * (tw * 0.55);
        }

        // Deep river water base tinted by shallow muddy emerald near the banks.
        let deep_col = vec3<f32>(0.010, 0.026, 0.034);
        var col = mix(deep_col, refl_col, clamp(fresnel * 1.15 + 0.14, 0.0, 0.94));

        // Warm shimmering reflections from torches and the lit stilt house.
        for (var i: i32 = 0; i < 4; i = i + 1) {
            let lpos = u.lights[i].xyz;
            let lint = u.lights[i].w;
            let to_light = lpos - in.world_pos;
            let d = length(to_light);
            let ldir = to_light / max(d, 0.001);
            let atten = lint / (1.0 + d * d * 0.055);
            let h = normalize(ldir + view_dir);
            let spec = pow(max(dot(n, h), 0.0), 28.0);
            let diffuse_glow = max(dot(n, ldir), 0.0) * 0.16;
            let lcol = select(torch_color, window_color, i == 3);
            col = col + lcol * (spec * 1.35 + diffuse_glow) * atten;
        }

        col = mix(col, fog_color, fog_amount);
        return vec4<f32>(aces_tonemap(col), 1.0);
    }

    // Standard lit world geometry: terrain, mangroves, aerial roots, reeds, stilt house.
    let n = normalize(in.world_normal);
    let hemi = n.y * 0.5 + 0.5;
    let ambient = mix(vec3<f32>(0.024, 0.030, 0.042), vec3<f32>(0.075, 0.105, 0.155), hemi);
    let moon_ndotl = max(dot(n, moon_dir), 0.0);
    let moon_rim = pow(1.0 - max(dot(n, view_dir), 0.0), 3.0) * max(dot(-view_dir, moon_dir) * 0.5 + 0.5, 0.0);
    var lit = in.color * (ambient + vec3<f32>(0.18, 0.24, 0.34) * moon_ndotl);
    lit = lit + in.color * vec3<f32>(0.16, 0.22, 0.32) * moon_rim * 0.45;

    // Dynamic warm illumination from the torches and lit stilt house.
    for (var i: i32 = 0; i < 4; i = i + 1) {
        let lpos = u.lights[i].xyz;
        let lint = u.lights[i].w;
        let to_light = lpos - in.world_pos;
        let d = length(to_light);
        let ldir = to_light / max(d, 0.001);
        let ndotl = max(dot(n, ldir), 0.0);
        // Gentle wrap lighting keeps leaves & bark warmly illuminated near torches.
        let wrap = max(ndotl * 0.78 + 0.22, 0.0);
        let atten = lint / (1.0 + d * d * 0.072);
        let lcol = select(torch_color, window_color, i == 3);
        lit = lit + in.color * lcol * (wrap * atten * 1.45);
    }

    lit = mix(lit, fog_color, fog_amount);
    return vec4<f32>(aces_tonemap(lit), 1.0);
}
"#;

const BLIT_WGSL: &str = r#"
struct Uniforms {
    view_proj: mat4x4<f32>,
    cam_pos_time: vec4<f32>,
    cam_right: vec4<f32>,
    cam_up: vec4<f32>,
    cam_forward: vec4<f32>,
    params: vec4<f32>,
    lights: array<vec4<f32>, 4>,
};

@group(0) @binding(0)
var<uniform> u: Uniforms;
@group(0) @binding(1)
var scene_tex: texture_2d<f32>;
@group(0) @binding(2)
var scene_samp: sampler;

struct VertexOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_blit(@builtin(vertex_index) vid: u32) -> VertexOut {
    var pos = array<vec2<f32>, 3>(
        vec2<f32>(-1.0, -1.0),
        vec2<f32>( 3.0, -1.0),
        vec2<f32>(-1.0,  3.0),
    );
    let p = pos[vid];
    var out: VertexOut;
    out.clip_pos = vec4<f32>(p, 0.0, 1.0);
    out.uv = vec2<f32>(p.x * 0.5 + 0.5, 0.5 - p.y * 0.5);
    return out;
}

@fragment
fn fs_blit(in: VertexOut) -> @location(0) vec4<f32> {
    let scene_col = textureSample(scene_tex, scene_samp, clamp(in.uv, vec2<f32>(0.0), vec2<f32>(1.0))).rgb;
    let vignette_d = length((in.uv - vec2<f32>(0.5)) * vec2<f32>(1.15, 1.05));
    let vig = smoothstep(1.08, 0.35, vignette_d);
    let framed = scene_col * mix(0.76, 1.0, vig);

    // Smooth fade to Ochre-Tinted Stone (#D6CFC2) over 4.0s -> 5.0s, zero text or branding.
    let ochre_stone = vec3<f32>(0.839, 0.812, 0.761);
    let dissolve = clamp(u.params.x, 0.0, 1.0);
    let out_rgb = mix(framed, ochre_stone, dissolve);
    return vec4<f32>(out_rgb, 1.0);
}
"#;

#[derive(Clone, Copy, Debug)]
struct IntroVertex {
    pos: [f32; 3],
    normal: [f32; 3],
    color: [f32; 3],
    material: f32,
}

impl IntroVertex {
    fn layout() -> wgpu::VertexBufferLayout<'static> {
        const ATTRS: [wgpu::VertexAttribute; 4] = wgpu::vertex_attr_array![
            0 => Float32x3,
            1 => Float32x3,
            2 => Float32x3,
            3 => Float32,
        ];
        wgpu::VertexBufferLayout {
            array_stride: VERTEX_STRIDE_BYTES,
            step_mode: wgpu::VertexStepMode::Vertex,
            attributes: &ATTRS,
        }
    }
}

struct SceneMesh {
    vertices: Vec<IntroVertex>,
    indices: Vec<u32>,
}

impl SceneMesh {
    fn new() -> Self {
        Self {
            vertices: Vec::new(),
            indices: Vec::new(),
        }
    }

    fn vertex_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.vertices.len() * VERTEX_STRIDE_BYTES as usize);
        for v in &self.vertices {
            for f in v.pos {
                out.extend_from_slice(&f.to_ne_bytes());
            }
            for f in v.normal {
                out.extend_from_slice(&f.to_ne_bytes());
            }
            for f in v.color {
                out.extend_from_slice(&f.to_ne_bytes());
            }
            out.extend_from_slice(&v.material.to_ne_bytes());
        }
        out
    }

    fn index_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.indices.len() * 4);
        for &idx in &self.indices {
            out.extend_from_slice(&idx.to_ne_bytes());
        }
        out
    }

    fn push_vertex(
        &mut self,
        pos: [f32; 3],
        normal: [f32; 3],
        color: [f32; 3],
        material: f32,
    ) -> u32 {
        let idx = self.vertices.len() as u32;
        self.vertices.push(IntroVertex {
            pos,
            normal: v_norm(normal),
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
            // +X
            (
                [1.0, 0.0, 0.0],
                [
                    [cx + hx, cy - hy, cz - hz],
                    [cx + hx, cy - hy, cz + hz],
                    [cx + hx, cy + hy, cz + hz],
                    [cx + hx, cy + hy, cz - hz],
                ],
            ),
            // -X
            (
                [-1.0, 0.0, 0.0],
                [
                    [cx - hx, cy - hy, cz + hz],
                    [cx - hx, cy - hy, cz - hz],
                    [cx - hx, cy + hy, cz - hz],
                    [cx - hx, cy + hy, cz + hz],
                ],
            ),
            // +Y
            (
                [0.0, 1.0, 0.0],
                [
                    [cx - hx, cy + hy, cz + hz],
                    [cx - hx, cy + hy, cz - hz],
                    [cx + hx, cy + hy, cz - hz],
                    [cx + hx, cy + hy, cz + hz],
                ],
            ),
            // -Y
            (
                [0.0, -1.0, 0.0],
                [
                    [cx - hx, cy - hy, cz - hz],
                    [cx - hx, cy - hy, cz + hz],
                    [cx + hx, cy - hy, cz + hz],
                    [cx + hx, cy - hy, cz - hz],
                ],
            ),
            // +Z
            (
                [0.0, 0.0, 1.0],
                [
                    [cx - hx, cy - hy, cz + hz],
                    [cx + hx, cy - hy, cz + hz],
                    [cx + hx, cy + hy, cz + hz],
                    [cx - hx, cy + hy, cz + hz],
                ],
            ),
            // -Z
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
        for (normal, corners) in faces {
            let i0 = self.push_vertex(corners[0], normal, color, material);
            let i1 = self.push_vertex(corners[1], normal, color, material);
            let i2 = self.push_vertex(corners[2], normal, color, material);
            let i3 = self.push_vertex(corners[3], normal, color, material);
            self.push_quad(i0, i1, i2, i3);
        }
    }

    fn add_tube(
        &mut self,
        points: &[[f32; 3]],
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
            let color = v_lerp(base_color, tip_color, t);

            let tangent = if r_idx == 0 {
                v_norm(v_sub(points[1], points[0]))
            } else if r_idx + 1 == rings {
                v_norm(v_sub(points[rings - 1], points[rings - 2]))
            } else {
                v_norm(v_sub(points[r_idx + 1], points[r_idx - 1]))
            };

            let ref_up = if tangent[1].abs() > 0.9 {
                [1.0, 0.0, 0.0]
            } else {
                [0.0, 1.0, 0.0]
            };
            let right = v_norm(v_cross(tangent, ref_up));
            let forward = v_norm(v_cross(right, tangent));

            for s in 0..sides {
                let ang = (s as f32 / sides as f32) * std::f32::consts::TAU;
                let ca = ang.cos();
                let sa = ang.sin();
                let normal = v_add(v_scale(right, ca), v_scale(forward, sa));
                let pos = v_add(p, v_scale(normal, radius));
                self.push_vertex(pos, normal, color, material);
            }
        }

        let stride = sides as u32;
        for r_idx in 0..(rings - 1) {
            let row0 = start + (r_idx as u32) * stride;
            let row1 = row0 + stride;
            for s in 0..sides {
                let next = (s + 1) % sides;
                let a = row0 + s as u32;
                let b = row0 + next as u32;
                let c = row1 + next as u32;
                let d = row1 + s as u32;
                self.push_quad(a, b, c, d);
            }
        }
    }

    fn add_foliage_dome(
        &mut self,
        center: [f32; 3],
        radii: [f32; 3],
        color_a: [f32; 3],
        color_b: [f32; 3],
        rng: &mut Rng32,
    ) {
        // Subdivided ellipsoid (20 * 4 = 80 triangles per cluster for lush rounded crowns).
        let phi = (1.0 + 5.0_f32.sqrt()) * 0.5;
        let base_verts = [
            [-1.0, phi, 0.0],
            [1.0, phi, 0.0],
            [-1.0, -phi, 0.0],
            [1.0, -phi, 0.0],
            [0.0, -1.0, phi],
            [0.0, 1.0, phi],
            [0.0, -1.0, -phi],
            [0.0, 1.0, -phi],
            [phi, 0.0, -1.0],
            [phi, 0.0, 1.0],
            [-phi, 0.0, -1.0],
            [-phi, 0.0, 1.0],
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

        for tri in base_tris {
            let v0 = v_norm(base_verts[tri[0]]);
            let v1 = v_norm(base_verts[tri[1]]);
            let v2 = v_norm(base_verts[tri[2]]);
            let m01 = v_norm(v_scale(v_add(v0, v1), 0.5));
            let m12 = v_norm(v_scale(v_add(v1, v2), 0.5));
            let m20 = v_norm(v_scale(v_add(v2, v0), 0.5));

            let sub_tris = [
                [v0, m01, m20],
                [v1, m12, m01],
                [v2, m20, m12],
                [m01, m12, m20],
            ];
            for st in sub_tris {
                let mut ids = [0u32; 3];
                for k in 0..3 {
                    let n = st[k];
                    let bump = 0.88 + 0.24 * (n[0] * 4.3 + n[2] * 3.7).sin().abs();
                    let jitter = 0.94 + rng.next_f32() * 0.12;
                    let scale = bump * jitter;
                    let p = [
                        center[0] + n[0] * radii[0] * scale,
                        center[1] + n[1] * radii[1] * scale,
                        center[2] + n[2] * radii[2] * scale,
                    ];
                    let height_mix = (n[1] * 0.5 + 0.5).clamp(0.0, 1.0);
                    let col = v_lerp(color_a, color_b, height_mix);
                    ids[k] = self.push_vertex(p, n, col, 0.0);
                }
                self.push_tri(ids[0], ids[1], ids[2]);
            }
        }
    }

    fn add_torch(&mut self, base: [f32; 3], height: f32, rng: &mut Rng32) {
        let top = [base[0], base[1] + height, base[2]];
        let mid = [
            base[0] + (rng.next_f32() - 0.5) * 0.04,
            base[1] + height * 0.5,
            base[2] + (rng.next_f32() - 0.5) * 0.04,
        ];
        // Tapered wooden torch pole.
        self.add_tube(
            &[base, mid, top],
            &[0.068, 0.056, 0.052],
            7,
            [0.14, 0.095, 0.062],
            [0.24, 0.16, 0.095],
            0.0,
        );
        // Woven/iron brazier cup holding the glowing embers.
        let cup_base = [top[0], top[1] - 0.02, top[2]];
        let cup_rim = [top[0], top[1] + 0.16, top[2]];
        self.add_tube(
            &[cup_base, cup_rim],
            &[0.065, 0.12],
            8,
            [0.11, 0.09, 0.08],
            [0.19, 0.12, 0.08],
            0.0,
        );
        // Multi-fin 3D flame mesh (`material = 3.0`).
        let f_base = [top[0], top[1] + 0.12, top[2]];
        let f_mid = [top[0], top[1] + 0.34, top[2]];
        let f_tip = [top[0], top[1] + 0.62, top[2]];
        self.add_tube(
            &[f_base, f_mid, f_tip],
            &[0.085, 0.115, 0.012],
            7,
            [1.0, 0.42, 0.08],
            [1.0, 0.92, 0.45],
            3.0,
        );
    }
}

/// Builds the complete serene nighttime mangrove river + torch-lit stilt house scene.
fn build_mangrove_river_scene() -> SceneMesh {
    let mut mesh = SceneMesh::new();
    let mut rng = Rng32(0x00A7_B9C3);

    // 1. Subdivided riverbed and lush overgrown banks (72 x 72 quads = 10,368 tris).
    let tx_count = 72usize;
    let tz_count = 72usize;
    let x_min = -26.0_f32;
    let x_max = 26.0_f32;
    let z_min = -42.0_f32;
    let z_max = 14.0_f32;

    let terrain_start = mesh.vertices.len() as u32;
    for iz in 0..=tz_count {
        let vz = iz as f32 / tz_count as f32;
        let z = z_min + (z_max - z_min) * vz;
        for ix in 0..=tx_count {
            let vx = ix as f32 / tx_count as f32;
            let x = x_min + (x_max - x_min) * vx;
            let y = terrain_height(x, z);
            let h_dx = (terrain_height(x + 0.25, z) - terrain_height(x - 0.25, z)) / 0.5;
            let h_dz = (terrain_height(x, z + 0.25) - terrain_height(x, z - 0.25)) / 0.5;
            let normal = v_norm([-h_dx, 1.0, -h_dz]);

            let mud = [0.09, 0.078, 0.058];
            let moss = [0.068, 0.125, 0.072];
            let fern_bank = [0.085, 0.165, 0.082];
            let blend = ((y + 0.25) / 1.5).clamp(0.0, 1.0);
            let mut color = v_lerp(mud, moss, blend);
            if y > 0.7 {
                color = v_lerp(color, fern_bank, ((y - 0.7) / 1.8).clamp(0.0, 1.0));
            }
            mesh.push_vertex([x, y, z], normal, color, 0.0);
        }
    }
    let t_stride = (tx_count + 1) as u32;
    for iz in 0..tz_count {
        for ix in 0..tx_count {
            let a = terrain_start + iz as u32 * t_stride + ix as u32;
            let b = a + 1;
            let c = a + t_stride + 1;
            let d = a + t_stride;
            mesh.push_quad(a, b, c, d);
        }
    }

    // 2. High-density open river water surface (80 x 80 quads = 12,800 tris, material = 1.0).
    let wx_count = 80usize;
    let wz_count = 80usize;
    let water_start = mesh.vertices.len() as u32;
    for iz in 0..=wz_count {
        let vz = iz as f32 / wz_count as f32;
        let z = z_min + (z_max - z_min) * vz;
        for ix in 0..=wx_count {
            let vx = ix as f32 / wx_count as f32;
            let x = x_min + (x_max - x_min) * vx;
            mesh.push_vertex([x, 0.0, z], [0.0, 1.0, 0.0], [0.02, 0.05, 0.07], 1.0);
        }
    }
    let w_stride = (wx_count + 1) as u32;
    for iz in 0..wz_count {
        for ix in 0..wx_count {
            let a = water_start + iz as u32 * w_stride + ix as u32;
            let b = a + 1;
            let c = a + w_stride + 1;
            let d = a + w_stride;
            mesh.push_quad(a, b, c, d);
        }
    }

    // 3. Fourteen mangrove trees with twisted trunks, arched aerial prop roots, and leafy crowns.
    let trees: [([f32; 2], f32, f32); 14] = [
        ([-6.2, 4.2], 5.6, 0.85),
        ([-5.4, -1.8], 6.3, 0.92),
        ([-6.8, -7.8], 7.0, 1.05),
        ([-4.9, -14.2], 6.2, 0.96),
        ([-7.6, -21.0], 7.5, 1.12),
        ([-4.4, -27.5], 6.8, 1.00),
        ([5.8, 3.6], 5.9, 0.88),
        ([6.5, -2.5], 6.6, 0.98),
        ([8.6, -9.2], 7.1, 1.04),
        ([9.8, -16.8], 7.8, 1.18),
        ([7.2, -23.5], 6.9, 1.02),
        ([3.2, -29.8], 7.4, 1.10),
        ([-11.2, -10.5], 8.2, 1.25),
        ([11.4, -12.2], 8.0, 1.20),
    ];

    for ([tx, tz], height, scale) in trees {
        let base_y = terrain_height(tx, tz).min(0.18);
        let lean_dir = if tx < 0.0 { 1.0 } else { -1.0 };
        let lean_x = lean_dir * (1.2 + rng.next_f32() * 1.1) * scale;
        let lean_z = (rng.next_f32() - 0.5) * 1.4 * scale;

        let mut trunk_pts = Vec::with_capacity(6);
        let mut trunk_r = Vec::with_capacity(6);
        for i in 0..6 {
            let t = i as f32 / 5.0;
            let curve = t * t;
            let wobble = (t * std::f32::consts::PI).sin() * 0.25 * lean_dir;
            trunk_pts.push([
                tx + lean_x * curve + wobble,
                base_y + height * t,
                tz + lean_z * curve,
            ]);
            trunk_r.push((0.40 - t * 0.25) * scale);
        }
        mesh.add_tube(
            &trunk_pts,
            &trunk_r,
            10,
            [0.145, 0.105, 0.072],
            [0.20, 0.155, 0.105],
            0.0,
        );

        // Arching aerial mangrove prop roots plunging gracefully into the river water.
        let root_count = 6 + (rng.next_u32() % 3) as usize;
        for ri in 0..root_count {
            let ang = (ri as f32 / root_count as f32) * std::f32::consts::TAU
                + (rng.next_f32() - 0.5) * 0.4;
            let attach_t = 0.18 + rng.next_f32() * 0.24;
            let start_pt = [
                tx + lean_x * attach_t * attach_t,
                base_y + height * attach_t,
                tz + lean_z * attach_t * attach_t,
            ];
            let reach = (1.6 + rng.next_f32() * 1.2) * scale;
            let end_pt = [tx + ang.cos() * reach, -0.55, tz + ang.sin() * reach];

            let mut r_pts = Vec::with_capacity(6);
            let mut r_rad = Vec::with_capacity(6);
            for s in 0..6 {
                let u = s as f32 / 5.0;
                let arch_y = (1.0 - u) * start_pt[1]
                    + u * end_pt[1]
                    + (u * std::f32::consts::PI).sin() * (0.55 + rng.next_f32() * 0.08);
                r_pts.push([
                    start_pt[0] + (end_pt[0] - start_pt[0]) * u,
                    arch_y,
                    start_pt[2] + (end_pt[2] - start_pt[2]) * u,
                ]);
                r_rad.push((0.115 - u * 0.045) * scale);
            }
            mesh.add_tube(
                &r_pts,
                &r_rad,
                7,
                [0.13, 0.095, 0.068],
                [0.09, 0.072, 0.052],
                0.0,
            );
        }

        // Layered lush mangrove canopy domes.
        let crown = trunk_pts[5];
        let clusters = 5 + (rng.next_u32() % 2) as usize;
        for ci in 0..clusters {
            let ca = (ci as f32 / clusters as f32) * std::f32::consts::TAU + rng.next_f32() * 0.5;
            let dist = if ci == 0 {
                0.0
            } else {
                (1.1 + rng.next_f32() * 1.1) * scale
            };
            let cx = crown[0] + ca.cos() * dist;
            let cy = crown[1]
                + (if ci == 0 {
                    0.45
                } else {
                    -0.25 + rng.next_f32() * 0.8
                });
            let cz = crown[2] + ca.sin() * dist;
            let r_xz = (1.45 + rng.next_f32() * 0.75) * scale;
            let r_y = (0.92 + rng.next_f32() * 0.42) * scale;
            mesh.add_foliage_dome(
                [cx, cy, cz],
                [r_xz, r_y, r_xz],
                [0.052, 0.135, 0.088],
                [0.115, 0.245, 0.135],
                &mut rng,
            );
        }
    }

    // 4. Overgrown riverbank reeds & ferns along both shorelines.
    for _ in 0..140 {
        let side = if rng.next_f32() < 0.5 { -1.0 } else { 1.0 };
        let z = -34.0 + rng.next_f32() * 44.0;
        let center_x = river_center_x(z);
        let bank_dist = 3.6 + rng.next_f32() * 4.2;
        let x = center_x + side * bank_dist;
        // Keep the stilt house deck area clear.
        if (x - 3.6).abs() < 2.9 && (z + 13.2).abs() < 2.8 {
            continue;
        }
        let y = terrain_height(x, z).max(-0.2);
        let h = 0.75 + rng.next_f32() * 1.25;
        let sway_x = (rng.next_f32() - 0.5) * 0.45 - side * 0.18;
        let sway_z = (rng.next_f32() - 0.5) * 0.45;
        mesh.add_tube(
            &[
                [x, y, z],
                [x + sway_x * 0.4, y + h * 0.55, z + sway_z * 0.4],
                [x + sway_x, y + h, z + sway_z],
            ],
            &[0.048, 0.032, 0.008],
            4,
            [0.058, 0.125, 0.068],
            [0.125, 0.235, 0.115],
            0.0,
        );
    }

    // 5. Wooden stilt house nestled over the river bend (x = 3.6, z = -13.2).
    let hx = 3.6_f32;
    let hz = -13.2_f32;
    let deck_y = 2.05_f32;
    let timber_dark = [0.16, 0.105, 0.068];
    let timber_mid = [0.28, 0.185, 0.115];
    let timber_light = [0.36, 0.24, 0.148];
    let thatch_dark = [0.22, 0.16, 0.095];
    let thatch_mid = [0.33, 0.24, 0.135];
    let window_glow = [1.0, 0.80, 0.42];

    // Six heavy cylindrical stilts descending into the riverbed.
    for sx in [-2.05_f32, 0.0, 2.05] {
        for sz in [-1.85_f32, 1.85] {
            mesh.add_tube(
                &[[hx + sx, -0.8, hz + sz], [hx + sx, deck_y + 0.05, hz + sz]],
                &[0.16, 0.14],
                8,
                timber_dark,
                timber_mid,
                0.0,
            );
        }
    }
    // Diagonal cross-bracing under the veranda.
    mesh.add_tube(
        &[[hx - 2.05, 0.25, hz + 1.85], [hx, deck_y - 0.1, hz + 1.85]],
        &[0.06, 0.06],
        5,
        timber_dark,
        timber_dark,
        0.0,
    );
    mesh.add_tube(
        &[[hx + 2.05, 0.25, hz + 1.85], [hx, deck_y - 0.1, hz + 1.85]],
        &[0.06, 0.06],
        5,
        timber_dark,
        timber_dark,
        0.0,
    );

    // Planked wrap-around deck / veranda.
    mesh.add_box([hx, deck_y, hz], [2.45, 0.11, 2.35], timber_mid, 0.0);

    // Wooden jetty and steps reaching out toward the river water.
    for step in 0..4 {
        let sy = deck_y - 0.36 * (step + 1) as f32;
        let sz = hz + 2.55 + step as f32 * 0.52;
        mesh.add_box([hx - 1.15, sy, sz], [0.68, 0.07, 0.28], timber_mid, 0.0);
    }
    mesh.add_box(
        [hx - 1.15, 0.42, hz + 4.95],
        [0.72, 0.09, 1.35],
        timber_dark,
        0.0,
    );
    for sx in [-1.68_f32, -0.62] {
        mesh.add_tube(
            &[[hx + sx, -0.6, hz + 6.0], [hx + sx, 0.95, hz + 6.0]],
            &[0.10, 0.09],
            7,
            timber_dark,
            timber_mid,
            0.0,
        );
    }

    // Cabin walls (slightly recessed from veranda edge).
    let wall_y = deck_y + 1.25;
    mesh.add_box(
        [hx, wall_y, hz - 0.18],
        [1.78, 1.18, 1.62],
        timber_light,
        0.0,
    );

    // Corner veranda posts supporting the overhanging gable roof.
    for px in [-2.28_f32, 2.28] {
        for pz in [-2.18_f32, 2.18] {
            mesh.add_box(
                [hx + px, deck_y + 1.28, hz + pz],
                [0.09, 1.28, 0.09],
                timber_dark,
                0.0,
            );
        }
    }
    // Veranda railings.
    mesh.add_box(
        [hx + 0.72, deck_y + 0.82, hz + 2.18],
        [1.56, 0.06, 0.06],
        timber_dark,
        0.0,
    );
    mesh.add_box(
        [hx - 2.28, deck_y + 0.82, hz],
        [0.06, 0.06, 2.18],
        timber_dark,
        0.0,
    );
    mesh.add_box(
        [hx + 2.28, deck_y + 0.82, hz],
        [0.06, 0.06, 2.18],
        timber_dark,
        0.0,
    );

    // Layered pitched thatch gable roof with wide overhanging eaves.
    let roof_tiers = 7usize;
    for tier in 0..roof_tiers {
        let f = tier as f32 / (roof_tiers - 1) as f32;
        let ry = deck_y + 2.48 + f * 1.48;
        let hw = 2.92 * (1.0 - f * 0.88);
        let hd = 2.85;
        let col = v_lerp(thatch_dark, thatch_mid, f);
        mesh.add_box([hx, ry, hz], [hw, 0.17, hd], col, 0.0);
    }
    mesh.add_box(
        [hx, deck_y + 4.10, hz],
        [0.22, 0.12, 2.92],
        timber_dark,
        0.0,
    );

    // Warmly lit windows + open doorway + porch lantern (`material = 2.0`).
    mesh.add_box(
        [hx - 0.92, wall_y + 0.08, hz + 1.46],
        [0.46, 0.56, 0.05],
        window_glow,
        2.0,
    );
    mesh.add_box(
        [hx + 0.86, wall_y + 0.16, hz + 1.46],
        [0.44, 0.40, 0.05],
        window_glow,
        2.0,
    );
    mesh.add_box(
        [hx - 1.80, wall_y + 0.16, hz - 0.15],
        [0.05, 0.40, 0.46],
        window_glow,
        2.0,
    );
    mesh.add_box(
        [hx + 1.80, wall_y + 0.16, hz - 0.15],
        [0.05, 0.40, 0.46],
        window_glow,
        2.0,
    );
    // Warmly lit open doorway frame & hanging porch lantern.
    mesh.add_box(
        [hx - 0.02, wall_y - 0.25, hz + 1.46],
        [0.34, 0.88, 0.05],
        window_glow,
        2.0,
    );
    mesh.add_box(
        [hx - 0.02, deck_y + 2.05, hz + 2.05],
        [0.11, 0.17, 0.11],
        window_glow,
        2.0,
    );

    // 6. Lit torches: 3 standing near the stilt house along the river/jetty + 3 on the house.
    let torch_positions: [([f32; 3], f32); 6] = [
        // Near the stilt house along the jetty and bank
        ([hx - 2.15, -0.35, hz + 5.75], 2.15),
        ([hx - 0.18, -0.35, hz + 5.15], 2.05),
        ([hx - 3.65, -0.15, hz + 1.85], 2.25),
        // Mounted directly on the stilt house veranda posts
        ([hx - 2.28, deck_y + 0.95, hz + 2.24], 0.95),
        ([hx + 2.28, deck_y + 0.95, hz + 2.24], 0.95),
        ([hx + 2.28, deck_y + 0.95, hz - 1.45], 0.95),
    ];
    for (pos, h) in torch_positions {
        mesh.add_torch(pos, h, &mut rng);
    }

    mesh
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

#[derive(Clone, Copy)]
struct CameraBasis {
    pos: [f32; 3],
    right: [f32; 3],
    up: [f32; 3],
    forward: [f32; 3],
    tan_half_fov: f32,
    view_proj: [[f32; 4]; 4],
}

fn compute_camera(progress: f32, aspect: f32) -> CameraBasis {
    let ease = progress * progress * (3.0 - 2.0 * progress);
    let pos = [
        -1.6 + ease * 2.25,
        2.75 - ease * 0.35 + (progress * std::f32::consts::PI).sin() * 0.12,
        10.2 - ease * 11.4,
    ];
    let target = [2.85 + ease * 0.35, 2.15 + ease * 0.15, -13.0];

    let forward = v_norm(v_sub(target, pos));
    let right = v_norm(v_cross(forward, [0.0, 1.0, 0.0]));
    let up = v_cross(right, forward);

    let fov_y = 48.0_f32.to_radians();
    let tan_half_fov = (fov_y * 0.5).tan();
    let near = 0.25_f32;
    let far = 95.0_f32;

    let view = [
        [right[0], up[0], -forward[0], 0.0],
        [right[1], up[1], -forward[1], 0.0],
        [right[2], up[2], -forward[2], 0.0],
        [
            -v_dot(right, pos),
            -v_dot(up, pos),
            v_dot(forward, pos),
            1.0,
        ],
    ];
    let f = 1.0 / tan_half_fov;
    let proj = [
        [f / aspect.max(0.2), 0.0, 0.0, 0.0],
        [0.0, f, 0.0, 0.0],
        [0.0, 0.0, far / (near - far), -1.0],
        [0.0, 0.0, (far * near) / (near - far), 0.0],
    ];

    CameraBasis {
        pos,
        right,
        up,
        forward,
        tan_half_fov,
        view_proj: mat4_mul(proj, view),
    }
}

#[derive(Clone, Copy)]
struct IntroUniforms {
    view_proj: [[f32; 4]; 4],
    cam_pos_time: [f32; 4],
    cam_right: [f32; 4],
    cam_up: [f32; 4],
    cam_forward: [f32; 4],
    params: [f32; 4],
    lights: [[f32; 4]; 4],
}

impl IntroUniforms {
    fn from_state(elapsed: f32, progress: f32, dissolve: f32, intensity: f32, aspect: f32) -> Self {
        let cam = compute_camera(progress, aspect);
        let t = elapsed * intensity;
        let f1 = 1.0 + 0.16 * (t * 9.3).sin() + 0.09 * (t * 17.1).cos();
        let f2 = 1.0 + 0.14 * (t * 11.7 + 1.3).sin() + 0.08 * (t * 19.4).cos();
        let f3 = 1.0 + 0.12 * (t * 8.1 + 2.7).sin() + 0.07 * (t * 15.2).cos();
        let fh = 1.0 + 0.05 * (t * 2.5).sin();

        Self {
            view_proj: cam.view_proj,
            cam_pos_time: [cam.pos[0], cam.pos[1], cam.pos[2], elapsed],
            cam_right: [cam.right[0], cam.right[1], cam.right[2], cam.tan_half_fov],
            cam_up: [cam.up[0], cam.up[1], cam.up[2], aspect],
            cam_forward: [cam.forward[0], cam.forward[1], cam.forward[2], intensity],
            params: [dissolve, progress, 0.0, 0.0],
            lights: [
                // Standing jetty/riverbank torches near stilt house
                [2.42, 2.05, -7.85, 3.6 * f1],
                [-0.05, 2.38, -11.35, 3.2 * f2],
                // Veranda torches mounted on the stilt house
                [3.60, 3.55, -10.95, 3.4 * f3],
                // Lit stilt-house interior glow radiating across porch and river
                [3.60, 3.30, -12.60, 4.4 * fh],
            ],
        }
    }

    fn to_bytes(self) -> [u8; UNIFORM_BYTE_SIZE] {
        let mut out = [0u8; UNIFORM_BYTE_SIZE];
        let mut off = 0usize;
        for col in self.view_proj {
            for val in col {
                out[off..off + 4].copy_from_slice(&val.to_ne_bytes());
                off += 4;
            }
        }
        for vec in [
            self.cam_pos_time,
            self.cam_right,
            self.cam_up,
            self.cam_forward,
            self.params,
        ] {
            for val in vec {
                out[off..off + 4].copy_from_slice(&val.to_ne_bytes());
                off += 4;
            }
        }
        for light in self.lights {
            for val in light {
                out[off..off + 4].copy_from_slice(&val.to_ne_bytes());
                off += 4;
            }
        }
        out
    }
}

struct OffscreenTargets {
    width: u32,
    height: u32,
    color_view: wgpu::TextureView,
    depth_view: wgpu::TextureView,
    blit_bind_group: wgpu::BindGroup,
}

/// GPU assets for the 5-second 3D nighttime mangrove river scene.
/// Stored in `egui_wgpu::Renderer::callback_resources` and freed immediately when the intro ends.
struct MangroveGpuResources {
    sky_pipeline: wgpu::RenderPipeline,
    world_pipeline: wgpu::RenderPipeline,
    blit_pipeline: wgpu::RenderPipeline,
    scene_bind_group: wgpu::BindGroup,
    blit_bgl: wgpu::BindGroupLayout,
    uniform_buffer: wgpu::Buffer,
    vertex_buffer: wgpu::Buffer,
    index_buffer: wgpu::Buffer,
    index_count: u32,
    sampler: wgpu::Sampler,
    targets: OffscreenTargets,
}

impl MangroveGpuResources {
    fn new(
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        surface_format: wgpu::TextureFormat,
        width: u32,
        height: u32,
    ) -> Self {
        let mesh = build_mangrove_river_scene();
        let v_bytes = mesh.vertex_bytes();
        let i_bytes = mesh.index_bytes();
        let index_count = mesh.indices.len() as u32;

        let vertex_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("intro.mangrove.vertices"),
            size: v_bytes.len() as u64,
            usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        queue.write_buffer(&vertex_buffer, 0, &v_bytes);

        let index_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("intro.mangrove.indices"),
            size: i_bytes.len() as u64,
            usage: wgpu::BufferUsages::INDEX | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        queue.write_buffer(&index_buffer, 0, &i_bytes);

        let uniform_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("intro.mangrove.uniforms"),
            size: UNIFORM_BYTE_SIZE as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let scene_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("intro.mangrove.scene.bgl"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            }],
        });

        let scene_bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("intro.mangrove.scene.bg"),
            layout: &scene_bgl,
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: uniform_buffer.as_entire_binding(),
            }],
        });

        let scene_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("intro.mangrove.scene.layout"),
            bind_group_layouts: &[Some(&scene_bgl)],
            immediate_size: 0,
        });

        let offscreen_format = wgpu::TextureFormat::Rgba8UnormSrgb;
        let depth_format = wgpu::TextureFormat::Depth24Plus;

        let sky_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("intro.mangrove.sky.wgsl"),
            source: wgpu::ShaderSource::Wgsl(SKY_WGSL.into()),
        });
        let sky_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("intro.mangrove.sky.pipeline"),
            layout: Some(&scene_layout),
            vertex: wgpu::VertexState {
                module: &sky_shader,
                entry_point: Some("vs_sky"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[],
            },
            fragment: Some(wgpu::FragmentState {
                module: &sky_shader,
                entry_point: Some("fs_sky"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[Some(wgpu::ColorTargetState {
                    format: offscreen_format,
                    blend: None,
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
            depth_stencil: Some(wgpu::DepthStencilState {
                format: depth_format,
                depth_write_enabled: Some(false),
                depth_compare: Some(wgpu::CompareFunction::Always),
                stencil: wgpu::StencilState::default(),
                bias: wgpu::DepthBiasState::default(),
            }),
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        let world_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("intro.mangrove.world.wgsl"),
            source: wgpu::ShaderSource::Wgsl(WORLD_WGSL.into()),
        });
        let world_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("intro.mangrove.world.pipeline"),
            layout: Some(&scene_layout),
            vertex: wgpu::VertexState {
                module: &world_shader,
                entry_point: Some("vs_world"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[Some(IntroVertex::layout())],
            },
            fragment: Some(wgpu::FragmentState {
                module: &world_shader,
                entry_point: Some("fs_world"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[Some(wgpu::ColorTargetState {
                    format: offscreen_format,
                    blend: None,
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
            depth_stencil: Some(wgpu::DepthStencilState {
                format: depth_format,
                depth_write_enabled: Some(true),
                depth_compare: Some(wgpu::CompareFunction::LessEqual),
                stencil: wgpu::StencilState::default(),
                bias: wgpu::DepthBiasState::default(),
            }),
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        let blit_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("intro.mangrove.blit.bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });

        let blit_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("intro.mangrove.blit.layout"),
            bind_group_layouts: &[Some(&blit_bgl)],
            immediate_size: 0,
        });

        let blit_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("intro.mangrove.blit.wgsl"),
            source: wgpu::ShaderSource::Wgsl(BLIT_WGSL.into()),
        });
        let blit_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("intro.mangrove.blit.pipeline"),
            layout: Some(&blit_layout),
            vertex: wgpu::VertexState {
                module: &blit_shader,
                entry_point: Some("vs_blit"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[],
            },
            fragment: Some(wgpu::FragmentState {
                module: &blit_shader,
                entry_point: Some("fs_blit"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[Some(wgpu::ColorTargetState {
                    format: surface_format,
                    blend: Some(wgpu::BlendState::REPLACE),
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

        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("intro.mangrove.sampler"),
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            mipmap_filter: wgpu::MipmapFilterMode::Nearest,
            ..Default::default()
        });

        let targets = create_offscreen_targets(
            device,
            &blit_bgl,
            &uniform_buffer,
            &sampler,
            offscreen_format,
            depth_format,
            width,
            height,
        );

        Self {
            sky_pipeline,
            world_pipeline,
            blit_pipeline,
            scene_bind_group,
            blit_bgl,
            uniform_buffer,
            vertex_buffer,
            index_buffer,
            index_count,
            sampler,
            targets,
        }
    }

    fn ensure_size(&mut self, device: &wgpu::Device, width: u32, height: u32) {
        if self.targets.width == width && self.targets.height == height {
            return;
        }
        self.targets = create_offscreen_targets(
            device,
            &self.blit_bgl,
            &self.uniform_buffer,
            &self.sampler,
            wgpu::TextureFormat::Rgba8UnormSrgb,
            wgpu::TextureFormat::Depth24Plus,
            width,
            height,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn create_offscreen_targets(
    device: &wgpu::Device,
    blit_bgl: &wgpu::BindGroupLayout,
    uniform_buffer: &wgpu::Buffer,
    sampler: &wgpu::Sampler,
    color_format: wgpu::TextureFormat,
    depth_format: wgpu::TextureFormat,
    width: u32,
    height: u32,
) -> OffscreenTargets {
    let w = width.clamp(1, MAX_OFFSCREEN_WIDTH);
    let h = height.clamp(1, MAX_OFFSCREEN_HEIGHT);
    let size = wgpu::Extent3d {
        width: w,
        height: h,
        depth_or_array_layers: 1,
    };

    let color_tex = device.create_texture(&wgpu::TextureDescriptor {
        label: Some("intro.mangrove.color"),
        size,
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format: color_format,
        usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::TEXTURE_BINDING,
        view_formats: &[],
    });
    let color_view = color_tex.create_view(&wgpu::TextureViewDescriptor::default());

    let depth_tex = device.create_texture(&wgpu::TextureDescriptor {
        label: Some("intro.mangrove.depth"),
        size,
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format: depth_format,
        usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
        view_formats: &[],
    });
    let depth_view = depth_tex.create_view(&wgpu::TextureViewDescriptor::default());

    let blit_bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("intro.mangrove.blit.bg"),
        layout: blit_bgl,
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: uniform_buffer.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: wgpu::BindingResource::TextureView(&color_view),
            },
            wgpu::BindGroupEntry {
                binding: 2,
                resource: wgpu::BindingResource::Sampler(sampler),
            },
        ],
    });

    OffscreenTargets {
        width: w,
        height: h,
        color_view,
        depth_view,
        blit_bind_group,
    }
}

struct MangrovePaintCallback {
    uniforms: IntroUniforms,
    target_format: wgpu::TextureFormat,
}

impl egui_wgpu::CallbackTrait for MangrovePaintCallback {
    fn prepare(
        &self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        screen_descriptor: &egui_wgpu::ScreenDescriptor,
        encoder: &mut wgpu::CommandEncoder,
        callback_resources: &mut egui_wgpu::CallbackResources,
    ) -> Vec<wgpu::CommandBuffer> {
        let width = screen_descriptor.size_in_pixels[0].clamp(1, MAX_OFFSCREEN_WIDTH);
        let height = screen_descriptor.size_in_pixels[1].clamp(1, MAX_OFFSCREEN_HEIGHT);

        if callback_resources.get::<MangroveGpuResources>().is_none() {
            callback_resources.insert(MangroveGpuResources::new(
                device,
                queue,
                self.target_format,
                width,
                height,
            ));
        }

        if let Some(gpu) = callback_resources.get_mut::<MangroveGpuResources>() {
            gpu.ensure_size(device, width, height);
            queue.write_buffer(&gpu.uniform_buffer, 0, &self.uniforms.to_bytes());

            let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("intro.mangrove.offscreen"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &gpu.targets.color_view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color {
                            r: 0.012,
                            g: 0.022,
                            b: 0.044,
                            a: 1.0,
                        }),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: Some(wgpu::RenderPassDepthStencilAttachment {
                    view: &gpu.targets.depth_view,
                    depth_ops: Some(wgpu::Operations {
                        load: wgpu::LoadOp::Clear(1.0),
                        store: wgpu::StoreOp::Store,
                    }),
                    stencil_ops: None,
                }),
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });

            // Pass 1a: Starlit night sky backdrop.
            pass.set_pipeline(&gpu.sky_pipeline);
            pass.set_bind_group(0, &gpu.scene_bind_group, &[]);
            pass.draw(0..3, 0..1);

            // Pass 1b: 3D mangrove river, reeds, stilt house, lit windows, and flickering torches.
            pass.set_pipeline(&gpu.world_pipeline);
            pass.set_bind_group(0, &gpu.scene_bind_group, &[]);
            pass.set_vertex_buffer(0, gpu.vertex_buffer.slice(..));
            pass.set_index_buffer(gpu.index_buffer.slice(..), wgpu::IndexFormat::Uint32);
            pass.draw_indexed(0..gpu.index_count, 0, 0..1);
        }

        Vec::new()
    }

    fn paint(
        &self,
        _info: egui::PaintCallbackInfo,
        render_pass: &mut wgpu::RenderPass<'static>,
        callback_resources: &egui_wgpu::CallbackResources,
    ) {
        if let Some(gpu) = callback_resources.get::<MangroveGpuResources>() {
            render_pass.set_pipeline(&gpu.blit_pipeline);
            render_pass.set_bind_group(0, &gpu.targets.blit_bind_group, &[]);
            render_pass.draw(0..3, 0..1);
        }
    }
}

struct ActiveIntroState {
    elapsed_secs: f32,
    gpu_registered: bool,
}

/// 5-second native `wgpu` 3D startup intro (Metal on macOS, Vulkan on Linux/NVIDIA,
/// DirectX 12 / Vulkan on Windows/NVIDIA) depicting a serene nighttime mangrove river,
/// starlit sky, and torch-lit stilt house. Fades cleanly to the GUI with zero text or branding.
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

    /// Immediately ends the intro and frees all GPU buffers, textures, and pipelines.
    pub fn skip_and_free(&mut self, render_state: Option<&egui_wgpu::RenderState>) {
        if let Some(assets) = self.active.take()
            && assets.gpu_registered
            && let Some(rs) = render_state
        {
            rs.renderer
                .write()
                .callback_resources
                .remove::<MangroveGpuResources>();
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

    /// Renders the 3D nighttime mangrove river scene and fades to `#D6CFC2` over `4.0s..5.0s`.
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
                    let cb = egui_wgpu::Callback::new_paint_callback(
                        rect,
                        MangrovePaintCallback {
                            uniforms: IntroUniforms::from_state(
                                elapsed, progress, dissolve, intensity, aspect,
                            ),
                            target_format: rs.target_format,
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

fn blend_color(a: egui::Color32, b: egui::Color32, t: f32) -> egui::Color32 {
    let k = t.clamp(0.0, 1.0);
    let r = (f32::from(a.r()) + (f32::from(b.r()) - f32::from(a.r())) * k).round() as u8;
    let g = (f32::from(a.g()) + (f32::from(b.g()) - f32::from(a.g())) * k).round() as u8;
    let bl = (f32::from(a.b()) + (f32::from(b.b()) - f32::from(a.b())) * k).round() as u8;
    egui::Color32::from_rgb(r, g, bl)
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

fn v_add(a: [f32; 3], b: [f32; 3]) -> [f32; 3] {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}

fn v_sub(a: [f32; 3], b: [f32; 3]) -> [f32; 3] {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}

fn v_scale(a: [f32; 3], s: f32) -> [f32; 3] {
    [a[0] * s, a[1] * s, a[2] * s]
}

fn v_dot(a: [f32; 3], b: [f32; 3]) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

fn v_cross(a: [f32; 3], b: [f32; 3]) -> [f32; 3] {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}

fn v_norm(a: [f32; 3]) -> [f32; 3] {
    let len = v_dot(a, a).sqrt();
    if len > 1e-6 {
        [a[0] / len, a[1] / len, a[2] / len]
    } else {
        [0.0, 1.0, 0.0]
    }
}

fn v_lerp(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    [
        a[0] + (b[0] - a[0]) * t,
        a[1] + (b[1] - a[1]) * t,
        a[2] + (b[2] - a[2]) * t,
    ]
}

fn mat4_mul(a: [[f32; 4]; 4], b: [[f32; 4]; 4]) -> [[f32; 4]; 4] {
    let mut out = [[0.0; 4]; 4];
    for c in 0..4 {
        for r in 0..4 {
            out[c][r] =
                a[0][r] * b[c][0] + a[1][r] * b[c][1] + a[2][r] * b[c][2] + a[3][r] * b[c][3];
        }
    }
    out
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
    fn procedural_mangrove_scene_builds_med_high_poly_geometry_with_torches_and_lit_house() {
        let mesh = build_mangrove_river_scene();
        let tri_count = mesh.indices.len() / 3;
        assert!(
            (25_000..=60_000).contains(&tri_count),
            "unexpected triangle count: {tri_count}"
        );
        let v_len = mesh.vertices.len() as u32;
        assert!(mesh.indices.iter().all(|&i| i < v_len));

        let mut has_world = false;
        let mut has_water = false;
        let mut has_window = false;
        let mut has_flame = false;
        for v in &mesh.vertices {
            assert!(v.pos.iter().all(|c| c.is_finite()));
            assert!(v.normal.iter().all(|c| c.is_finite()));
            assert!(v.color.iter().all(|c| c.is_finite()));
            if v.material < 0.5 {
                has_world = true;
            } else if v.material < 1.5 {
                has_water = true;
            } else if v.material < 2.5 {
                has_window = true;
            } else {
                has_flame = true;
            }
        }
        assert!(has_world && has_water && has_window && has_flame);

        let uniforms = IntroUniforms::from_state(2.2, 0.44, 0.0, 1.0, 16.0 / 9.0);
        assert_eq!(uniforms.to_bytes().len(), UNIFORM_BYTE_SIZE);
    }
}
