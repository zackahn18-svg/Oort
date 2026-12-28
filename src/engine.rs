#![allow(dead_code)]

use bytemuck::{Pod, Zeroable};
use eframe::{egui, egui_wgpu, wgpu};
use glam::{Mat4, Vec3};

/// Maximum offscreen render dimensions to keep GPU memory and frame time balanced.
pub const MAX_ENGINE_WIDTH: u32 = 2560;
pub const MAX_ENGINE_HEIGHT: u32 = 1440;
/// Shadow map resolution for soft PCF shadows from moon and canopy occlusion.
pub const SHADOW_MAP_SIZE: u32 = 2048;

pub const MAT_TERRAIN: f32 = 0.0;
pub const MAT_BARK: f32 = 1.0;
pub const MAT_TIMBER: f32 = 2.0;
pub const MAT_THATCH: f32 = 3.0;
pub const MAT_CANOPY: f32 = 4.0;
pub const MAT_EMISSIVE_WINDOW: f32 = 5.0;
pub const MAT_EMISSIVE_FLAME: f32 = 6.0;
pub const MAT_FIREFLY: f32 = 7.0;

/// GPU vertex format for static displaced PBR world geometry (`48` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
pub struct EngineVertex {
    pub pos: [f32; 3],
    pub normal: [f32; 3],
    pub uv: [f32; 2],
    pub color: [f32; 3],
    pub material: f32,
}

impl EngineVertex {
    pub fn layout() -> wgpu::VertexBufferLayout<'static> {
        const ATTRS: [wgpu::VertexAttribute; 5] = wgpu::vertex_attr_array![
            0 => Float32x3,
            1 => Float32x3,
            2 => Float32x2,
            3 => Float32x3,
            4 => Float32,
        ];
        wgpu::VertexBufferLayout {
            array_stride: size_of::<EngineVertex>() as u64,
            step_mode: wgpu::VertexStepMode::Vertex,
            attributes: &ATTRS,
        }
    }
}

/// GPU vertex format for the high-poly displaced planar-reflective river mesh (`20` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
pub struct WaterVertex {
    pub pos: [f32; 3],
    pub uv: [f32; 2],
}

impl WaterVertex {
    pub fn layout() -> wgpu::VertexBufferLayout<'static> {
        const ATTRS: [wgpu::VertexAttribute; 2] = wgpu::vertex_attr_array![
            0 => Float32x3,
            1 => Float32x2,
        ];
        wgpu::VertexBufferLayout {
            array_stride: size_of::<WaterVertex>() as u64,
            step_mode: wgpu::VertexStepMode::Vertex,
            attributes: &ATTRS,
        }
    }
}

/// Hardware instance record for alpha-cut mangrove leaf sprigs and riverbank reeds (`48` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
pub struct FoliageInstance {
    /// `xyz` = world anchor position, `w` = uniform scale.
    pub pos_scale: [f32; 4],
    /// `x` = yaw, `y` = pitch, `z` = roll, `w` = wind phase offset.
    pub rot_wind: [f32; 4],
    /// `rgb` = linear albedo tint, `w` = kind (`0.0` leaf cluster, `1.0` reed/fern blade).
    pub tint_kind: [f32; 4],
}

impl FoliageInstance {
    pub fn layout() -> wgpu::VertexBufferLayout<'static> {
        const ATTRS: [wgpu::VertexAttribute; 3] = wgpu::vertex_attr_array![
            5 => Float32x4,
            6 => Float32x4,
            7 => Float32x4,
        ];
        wgpu::VertexBufferLayout {
            array_stride: size_of::<FoliageInstance>() as u64,
            step_mode: wgpu::VertexStepMode::Instance,
            attributes: &ATTRS,
        }
    }
}

/// Geometry package uploaded once to GPU memory for the lifetime of the intro sequence.
pub struct ScenePackage {
    pub world_vertices: Vec<EngineVertex>,
    pub world_indices: Vec<u32>,
    pub water_vertices: Vec<WaterVertex>,
    pub water_indices: Vec<u32>,
    pub card_vertices: Vec<WaterVertex>,
    pub card_indices: Vec<u32>,
    pub foliage_instances: Vec<FoliageInstance>,
}

/// Shared 16-byte-aligned uniform block (`352` bytes) for all 5 RenderGraph passes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
pub struct SceneUniforms {
    pub view_proj: [[f32; 4]; 4],
    pub refl_view_proj: [[f32; 4]; 4],
    pub light_view_proj: [[f32; 4]; 4],
    /// `xyz` = camera position, `w` = elapsed seconds.
    pub cam_pos_time: [f32; 4],
    /// `xyz` = camera right, `w` = `tan(fov_y / 2)`.
    pub cam_right: [f32; 4],
    /// `xyz` = camera up, `w` = aspect ratio.
    pub cam_up: [f32; 4],
    /// `xyz` = camera forward, `w` = animation intensity (`0.0..=1.0`).
    pub cam_forward: [f32; 4],
    /// `x` = dissolve (`0..1`), `y` = progress (`0..1`), `z` = clip above water (`1.0`/`0.0`), `w` = bloom pass dir (`0` H, `1` V).
    pub params: [f32; 4],
    /// Four dynamic flickering warm light clusters (`xyz` position, `w` intensity).
    pub lights: [[f32; 4]; 4],
    /// `x` = fog density, `y` = fog height falloff, `z` = bloom strength, `w` = exposure.
    pub fog_params: [f32; 4],
}

impl SceneUniforms {
    /// Produces the paired mirrored camera uniforms used during the planar reflection pass.
    pub fn mirrored_for_water_plane(&self) -> Self {
        let mut r = *self;
        let refl_forward = Vec3::new(
            self.cam_forward[0],
            -self.cam_forward[1],
            self.cam_forward[2],
        )
        .normalize_or(Vec3::NEG_Z);
        let refl_right = refl_forward.cross(Vec3::NEG_Y).normalize_or(Vec3::NEG_X);
        let refl_up = refl_right.cross(refl_forward).normalize_or(Vec3::NEG_Y);

        r.view_proj = self.refl_view_proj;
        r.cam_pos_time[1] = -self.cam_pos_time[1];
        r.cam_right = [refl_right.x, refl_right.y, refl_right.z, self.cam_right[3]];
        r.cam_up = [refl_up.x, refl_up.y, refl_up.z, self.cam_up[3]];
        r.cam_forward = [
            refl_forward.x,
            refl_forward.y,
            refl_forward.z,
            self.cam_forward[3],
        ];
        r.params[2] = 1.0;
        r
    }

    /// Computes camera, planar reflection, and orthographic shadow matrices via `glam`.
    pub fn build_frame(
        pos: Vec3,
        target: Vec3,
        aspect: f32,
        elapsed: f32,
        progress: f32,
        dissolve: f32,
        intensity: f32,
        lights: [[f32; 4]; 4],
    ) -> Self {
        let safe_aspect = aspect.max(0.2);
        let fov_y = 48.0_f32.to_radians();
        let tan_half_fov = (fov_y * 0.5).tan();

        let forward = (target - pos).normalize_or(Vec3::NEG_Z);
        let right = forward.cross(Vec3::Y).normalize_or(Vec3::X);
        let up = right.cross(forward).normalize_or(Vec3::Y);

        let proj = mat4_perspective_rh(fov_y, safe_aspect, 0.25, 110.0);
        let view = mat4_look_at_rh(pos, target, Vec3::Y);
        let view_proj = proj * view;

        let refl_pos = Vec3::new(pos.x, -pos.y, pos.z);
        let refl_target = Vec3::new(target.x, -target.y, target.z);
        let refl_view = mat4_look_at_rh(refl_pos, refl_target, Vec3::NEG_Y);
        let refl_view_proj = proj * refl_view;

        // Directional moonlight shadow frustum framing the river bend, mangroves, and stilt house.
        let moon_dir = Vec3::new(-0.19, 0.29, -0.94).normalize();
        let shadow_center = Vec3::new(1.5, 1.5, -11.5);
        let shadow_eye = shadow_center + moon_dir * 32.0;
        let light_view = mat4_look_at_rh(shadow_eye, shadow_center, Vec3::Y);
        let light_proj = mat4_orthographic_rh(-22.0, 22.0, -22.0, 22.0, 1.0, 75.0);
        let light_view_proj = light_proj * light_view;

        Self {
            view_proj: view_proj.to_cols_array_2d(),
            refl_view_proj: refl_view_proj.to_cols_array_2d(),
            light_view_proj: light_view_proj.to_cols_array_2d(),
            cam_pos_time: [pos.x, pos.y, pos.z, elapsed],
            cam_right: [right.x, right.y, right.z, tan_half_fov],
            cam_up: [up.x, up.y, up.z, safe_aspect],
            cam_forward: [forward.x, forward.y, forward.z, intensity],
            params: [dissolve, progress, 0.0, 0.0],
            lights,
            fog_params: [0.021, 0.56, 0.34, 1.18],
        }
    }
}

fn mat4_perspective_rh(fov_y_radians: f32, aspect_ratio: f32, z_near: f32, z_far: f32) -> Mat4 {
    let f = 1.0 / (fov_y_radians * 0.5).tan();
    let inv = 1.0 / (z_near - z_far);
    Mat4::from_cols_array_2d(&[
        [f / aspect_ratio, 0.0, 0.0, 0.0],
        [0.0, f, 0.0, 0.0],
        [0.0, 0.0, z_far * inv, -1.0],
        [0.0, 0.0, (z_far * z_near) * inv, 0.0],
    ])
}

fn mat4_look_at_rh(eye: Vec3, center: Vec3, up: Vec3) -> Mat4 {
    let f = (center - eye).normalize_or(Vec3::NEG_Z);
    let s = f.cross(up).normalize_or(Vec3::X);
    let u = s.cross(f);
    Mat4::from_cols_array_2d(&[
        [s.x, u.x, -f.x, 0.0],
        [s.y, u.y, -f.y, 0.0],
        [s.z, u.z, -f.z, 0.0],
        [-s.dot(eye), -u.dot(eye), f.dot(eye), 1.0],
    ])
}

fn mat4_orthographic_rh(left: f32, right: f32, bottom: f32, top: f32, near: f32, far: f32) -> Mat4 {
    let rcp_w = 1.0 / (right - left);
    let rcp_h = 1.0 / (top - bottom);
    let rcp_d = 1.0 / (near - far);
    Mat4::from_cols_array_2d(&[
        [2.0 * rcp_w, 0.0, 0.0, 0.0],
        [0.0, 2.0 * rcp_h, 0.0, 0.0],
        [0.0, 0.0, rcp_d, 0.0],
        [
            -(left + right) * rcp_w,
            -(bottom + top) * rcp_h,
            near * rcp_d,
            1.0,
        ],
    ])
}

const COMMON_WGSL: &str = r#"
struct Uniforms {
    view_proj: mat4x4<f32>,
    refl_view_proj: mat4x4<f32>,
    light_view_proj: mat4x4<f32>,
    cam_pos_time: vec4<f32>,
    cam_right: vec4<f32>,
    cam_up: vec4<f32>,
    cam_forward: vec4<f32>,
    params: vec4<f32>,
    lights: array<vec4<f32>, 4>,
    fog_params: vec4<f32>,
};

fn hash31(p: vec3<f32>) -> f32 {
    var q = fract(p * 0.1031);
    q = q + dot(q, q.yzx + 33.33);
    return fract((q.x + q.y) * q.z);
}

fn hash21(p: vec2<f32>) -> f32 {
    var q = fract(vec3<f32>(p.x, p.y, p.x) * 0.1031);
    q = q + dot(q, q.yzx + 33.33);
    return fract((q.x + q.y) * q.z);
}

fn noise3(p: vec3<f32>) -> f32 {
    let i = floor(p);
    let f = fract(p);
    let u = f * f * (3.0 - 2.0 * f);
    let n000 = hash31(i + vec3<f32>(0.0, 0.0, 0.0));
    let n100 = hash31(i + vec3<f32>(1.0, 0.0, 0.0));
    let n010 = hash31(i + vec3<f32>(0.0, 1.0, 0.0));
    let n110 = hash31(i + vec3<f32>(1.0, 1.0, 0.0));
    let n001 = hash31(i + vec3<f32>(0.0, 0.0, 1.0));
    let n101 = hash31(i + vec3<f32>(1.0, 0.0, 1.0));
    let n011 = hash31(i + vec3<f32>(0.0, 1.0, 1.0));
    let n111 = hash31(i + vec3<f32>(1.0, 1.0, 1.0));
    let nx00 = mix(n000, n100, u.x);
    let nx10 = mix(n010, n110, u.x);
    let nx01 = mix(n001, n101, u.x);
    let nx11 = mix(n011, n111, u.x);
    let nxy0 = mix(nx00, nx10, u.y);
    let nxy1 = mix(nx01, nx11, u.y);
    return mix(nxy0, nxy1, u.z);
}

fn fbm3(p_in: vec3<f32>) -> f32 {
    var p = p_in;
    var val = 0.0;
    var amp = 0.5;
    for (var i: i32 = 0; i < 4; i = i + 1) {
        val = val + noise3(p) * amp;
        p = p * 2.04 + vec3<f32>(17.3, -11.7, 9.1);
        amp = amp * 0.5;
    }
    return val;
}

fn noise2(p: vec2<f32>) -> f32 {
    let i = floor(p);
    let f = fract(p);
    let u = f * f * (3.0 - 2.0 * f);
    return mix(
        mix(hash21(i + vec2<f32>(0.0, 0.0)), hash21(i + vec2<f32>(1.0, 0.0)), u.x),
        mix(hash21(i + vec2<f32>(0.0, 1.0)), hash21(i + vec2<f32>(1.0, 1.0)), u.x),
        u.y,
    );
}

fn fbm2(p_in: vec2<f32>) -> f32 {
    var p = p_in;
    var val = 0.0;
    var amp = 0.5;
    for (var i: i32 = 0; i < 4; i = i + 1) {
        val = val + noise2(p) * amp;
        p = p * 2.03 + vec2<f32>(12.7, -7.9);
        amp = amp * 0.5;
    }
    return val;
}

fn rot_euler(p: vec3<f32>, rot: vec3<f32>) -> vec3<f32> {
    let cy = cos(rot.x);
    let sy = sin(rot.x);
    let cp = cos(rot.y);
    let sp = sin(rot.y);
    let cr = cos(rot.z);
    let sr = sin(rot.z);

    // Roll (Z)
    let p1 = vec3<f32>(p.x * cr - p.y * sr, p.x * sr + p.y * cr, p.z);
    // Pitch (X)
    let p2 = vec3<f32>(p1.x, p1.y * cp - p1.z * sp, p1.y * sp + p1.z * cp);
    // Yaw (Y)
    return vec3<f32>(p2.x * cy + p2.z * sy, p2.y, -p2.x * sy + p2.z * cy);
}

// Procedural alpha-cut silhouette for serrated mangrove leaf sprigs (kind 0) and reed blades (kind 1).
fn foliage_alpha(uv: vec2<f32>, kind: f32) -> f32 {
    if (kind > 0.5) {
        // Tapered overgrown riverbank reed/fern frond with subtle side leaflets.
        let t = clamp(uv.y, 0.0, 1.0);
        let center_x = sin(t * 2.6) * 0.08;
        let width = (1.0 - t * t) * 0.34 * (0.72 + 0.28 * abs(sin(t * 18.0)));
        let dist = abs(uv.x - 0.5 - center_x);
        return smoothstep(width, max(width - 0.06, 0.001), dist);
    }
    // Three-leaf mangrove sprig cutout with veins & organic serration.
    let c0 = uv - vec2<f32>(0.50, 0.52);
    let l1 = length(vec2<f32>(c0.x * 2.25, (c0.y - 0.14) * 1.18));
    let l2 = length(vec2<f32>((c0.x + 0.21) * 1.95 + c0.y * 0.9, (c0.y + 0.08) * 1.45));
    let l3 = length(vec2<f32>((c0.x - 0.21) * 1.95 - c0.y * 0.9, (c0.y + 0.08) * 1.45));
    let d = min(l1, min(l2, l3));
    let serration = 0.045 * sin(atan2(c0.y, c0.x) * 16.0);
    return smoothstep(0.46 + serration, 0.34 + serration, d);
}

fn shadow_uv_depth(light_vp: mat4x4<f32>, world_pos: vec3<f32>) -> vec3<f32> {
    let lc = light_vp * vec4<f32>(world_pos, 1.0);
    let ndc = lc.xyz / max(lc.w, 0.0001);
    return vec3<f32>(ndc.x * 0.5 + 0.5, 0.5 - ndc.y * 0.5, ndc.z);
}

fn sample_soft_shadow(
    light_vp: mat4x4<f32>,
    world_pos: vec3<f32>,
    shadow_tex: texture_depth_2d,
    shadow_samp: sampler_comparison,
) -> f32 {
    let coord = shadow_uv_depth(light_vp, world_pos);
    let in_bounds = coord.x > 0.002 && coord.x < 0.998 && coord.y > 0.002 && coord.y < 0.998 && coord.z > 0.0 && coord.z < 1.0;
    let angle = hash21(world_pos.xz * 13.7 + world_pos.y) * 6.28318;
    let ca = cos(angle);
    let sa = sin(angle);
    let texel = 1.0 / 2048.0;
    let radius = texel * 2.6;

    // 12-tap Vogel-disk PCF rotated per fragment for soft natural penumbras.
    var acc = 0.0;
    for (var i: i32 = 0; i < 12; i = i + 1) {
        let fi = f32(i) + 0.5;
        let r = sqrt(fi / 12.0) * radius;
        let theta = fi * 2.3999632;
        let raw_off = vec2<f32>(cos(theta), sin(theta)) * r;
        let off = vec2<f32>(raw_off.x * ca - raw_off.y * sa, raw_off.x * sa + raw_off.y * ca);
        let sample_uv = clamp(coord.xy + off, vec2<f32>(0.0), vec2<f32>(1.0));
        acc = acc + textureSampleCompareLevel(shadow_tex, shadow_samp, sample_uv, coord.z - 0.0018);
    }
    return select(1.0, acc / 12.0, in_bounds);
}

// 8-step jittered raymarched volumetric river mist with shadowed moonlight & warm torch in-scattering.
fn apply_volumetric_fog(
    base_col: vec3<f32>,
    world_pos: vec3<f32>,
    u: Uniforms,
    shadow_tex: texture_depth_2d,
    shadow_samp: sampler_comparison,
) -> vec3<f32> {
    let cam_pos = u.cam_pos_time.xyz;
    let t = u.cam_pos_time.w * u.cam_forward.w;
    let seg = world_pos - cam_pos;
    let full_dist = length(seg);
    let max_dist = min(full_dist, 46.0);
    let ray_dir = seg / max(full_dist, 0.0001);
    let step_len = max_dist / 8.0;
    let jitter = hash21(world_pos.xz * 3.1 + world_pos.y * 5.7) * 0.85;

    let moon_dir = normalize(vec3<f32>(-0.19, 0.29, -0.94));
    let moon_phase = 0.45 + 0.55 * pow(max(dot(ray_dir, moon_dir), 0.0), 4.0);
    let torch_col = vec3<f32>(1.0, 0.56, 0.19);
    let house_col = vec3<f32>(1.0, 0.78, 0.42);
    let mist_base = vec3<f32>(0.036, 0.058, 0.095);

    var scattered = vec3<f32>(0.0);
    var transmittance = 1.0;

    for (var i: i32 = 0; i < 8; i = i + 1) {
        let d = (f32(i) + jitter) * step_len;
        let p = cam_pos + ray_dir * d;
        let height_falloff = exp(-max(p.y + 0.10, 0.0) * u.fog_params.y);
        let drift = vec3<f32>(t * 0.18, 0.0, t * 0.10);
        let noise_density = 0.55 + 0.65 * noise3(p * 0.24 + drift);
        let density = u.fog_params.x * height_falloff * noise_density;

        let sc = shadow_uv_depth(u.light_view_proj, p);
        let sun_vis = textureSampleCompareLevel(
            shadow_tex,
            shadow_samp,
            clamp(sc.xy, vec2<f32>(0.0), vec2<f32>(1.0)),
            sc.z - 0.002,
        );

        var local_light = mist_base + vec3<f32>(0.10, 0.16, 0.24) * moon_phase * sun_vis;
        for (var li: i32 = 0; li < 4; li = li + 1) {
            let lpos = u.lights[li].xyz;
            let lint = u.lights[li].w;
            let dl = length(lpos - p);
            let lcol = select(torch_col, house_col, li == 3);
            local_light = local_light + lcol * (lint * 0.11 / (1.0 + dl * dl * 0.12));
        }

        let step_ext = density * step_len;
        let step_trans = exp(-step_ext);
        scattered = scattered + local_light * (transmittance * (1.0 - step_trans));
        transmittance = transmittance * step_trans;
    }

    return base_col * transmittance + scattered;
}
"#;

const SHADOW_SHADER_BODY: &str = r#"
@group(0) @binding(0)
var<uniform> u: Uniforms;

struct WorldIn {
    @location(0) pos: vec3<f32>,
    @location(1) normal: vec3<f32>,
    @location(2) uv: vec2<f32>,
    @location(3) color: vec3<f32>,
    @location(4) material: f32,
};

@vertex
fn vs_shadow_world(in: WorldIn) -> @builtin(position) vec4<f32> {
    let t = u.cam_pos_time.w * u.cam_forward.w;
    var p = in.pos;
    if (in.material < 0.5) {
        p.y = p.y + (fbm3(vec3<f32>(p.x * 0.35, 0.0, p.z * 0.35)) - 0.5) * 0.34;
    } else if (in.material > 3.5 && in.material < 4.5) {
        p.x = p.x + sin(t * 1.4 + p.z * 0.5 + p.y * 0.3) * 0.09;
    }
    return u.light_view_proj * vec4<f32>(p, 1.0);
}

struct InstIn {
    @location(0) local_pos: vec3<f32>,
    @location(1) local_uv: vec2<f32>,
    @location(5) pos_scale: vec4<f32>,
    @location(6) rot_wind: vec4<f32>,
    @location(7) tint_kind: vec4<f32>,
};

struct ShadowOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
    @location(1) kind: f32,
};

@vertex
fn vs_shadow_instanced(in: InstIn) -> ShadowOut {
    let t = u.cam_pos_time.w * u.cam_forward.w;
    let sway = sin(t * 1.9 + in.rot_wind.w) * 0.08 * in.local_uv.y;
    let scaled = in.local_pos * in.pos_scale.w;
    let rotated = rot_euler(scaled, in.rot_wind.xyz);
    let world_p = in.pos_scale.xyz + rotated + vec3<f32>(sway, 0.0, sway * 0.6);

    var out: ShadowOut;
    out.clip_pos = u.light_view_proj * vec4<f32>(world_p, 1.0);
    out.uv = in.local_uv;
    out.kind = in.tint_kind.w;
    return out;
}

@fragment
fn fs_shadow_alpha(in: ShadowOut) {
    if (foliage_alpha(in.uv, in.kind) < 0.42) {
        discard;
    }
}
"#;

const SKY_SHADER_BODY: &str = r#"
@group(0) @binding(0)
var<uniform> u: Uniforms;
@group(0) @binding(1)
var shadow_tex: texture_depth_2d;
@group(0) @binding(2)
var shadow_samp: sampler_comparison;

struct SkyOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) ndc: vec2<f32>,
};

@vertex
fn vs_sky(@builtin(vertex_index) vid: u32) -> SkyOut {
    var pos = array<vec2<f32>, 3>(
        vec2<f32>(-1.0, -1.0),
        vec2<f32>( 3.0, -1.0),
        vec2<f32>(-1.0,  3.0),
    );
    let p = pos[vid];
    var out: SkyOut;
    out.clip_pos = vec4<f32>(p, 0.9999, 1.0);
    out.ndc = p;
    return out;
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
    let d = length(f - jitter * 0.56);
    let size = mix(0.055, 0.145, hash31(cell + vec3<f32>(21.0, 9.0, 5.0)));
    let core = smoothstep(size, size * 0.10, d);
    let twinkle = 0.72 + 0.28 * sin(time_secs * (1.6 + rnd * 3.8) * intensity + rnd * 51.0);
    let temp = hash31(cell + vec3<f32>(5.5, 29.3, 14.1));
    let tint = mix(vec3<f32>(0.72, 0.84, 1.0), vec3<f32>(1.0, 0.90, 0.74), temp);
    return tint * (core * twinkle * (0.95 + (rnd - threshold) * 18.0));
}

@fragment
fn fs_sky(in: SkyOut) -> @location(0) vec4<f32> {
    let tan_half_fov = u.cam_right.w;
    let aspect = u.cam_up.w;
    let time_secs = u.cam_pos_time.w;
    let intensity = u.cam_forward.w;

    let ray = normalize(
        u.cam_forward.xyz
        + u.cam_right.xyz * (in.ndc.x * aspect * tan_half_fov)
        + u.cam_up.xyz * (in.ndc.y * tan_half_fov)
    );

    let elev = clamp(ray.y, -0.3, 1.0);
    let zenith = vec3<f32>(0.018, 0.033, 0.086);
    let mid_sky = vec3<f32>(0.054, 0.126, 0.21);
    let horizon = vec3<f32>(0.65, 0.29, 0.19);

    var sky = mix(horizon, mid_sky, smoothstep(-0.02, 0.28, elev));
    sky = mix(sky, zenith, smoothstep(0.22, 0.86, elev));

    // Luminous Milky Way dust band across the nocturnal dome.
    let band_coord = ray.x * 0.62 + ray.y * 0.36 - ray.z * 0.44;
    let band = exp(-band_coord * band_coord * 13.0) * smoothstep(-0.02, 0.24, elev);
    let dust = fbm3(ray * 7.5 + vec3<f32>(0.0, 0.0, time_secs * 0.004 * intensity));
    sky = sky + vec3<f32>(0.055, 0.072, 0.125) * (band * (0.45 + dust * 0.95));

    // Drifting high nocturnal wisps.
    let cloud_uv = ray.xz / max(ray.y + 0.20, 0.18);
    let cloud = smoothstep(0.45, 0.85, fbm2(cloud_uv * 0.85 + vec2<f32>(time_secs * 0.018 * intensity, 0.4)))
        * smoothstep(0.02, 0.22, elev);
    sky = mix(sky, vec3<f32>(0.52, 0.26, 0.26), cloud * 0.34);

    // Three layered crisp starfields with HDR sparkles.
    let star_mask = smoothstep(-0.02, 0.14, elev) * (1.0 - cloud * 0.58);
    var stars = star_layer(ray, 52.0, 0.970, time_secs, intensity) * 1.4;
    stars = stars + star_layer(ray, 98.0, 0.978, time_secs + 13.0, intensity) * 1.05;
    stars = stars + star_layer(ray, 162.0, 0.985, time_secs + 29.0, intensity) * 0.7;
    sky = sky + stars * star_mask;

    // Moon disc & glowing halo casting directional moonlight.
    let moon_dir = normalize(vec3<f32>(-0.19, 0.29, -0.94));
    let moon_dot = max(dot(ray, moon_dir), 0.0);
    let moon_disc = smoothstep(0.9990, 0.9995, moon_dot);
    let moon_halo = pow(moon_dot, 42.0) * 0.28 + pow(moon_dot, 6.0) * 0.08;
    sky = sky + vec3<f32>(0.76, 0.86, 1.0) * moon_halo + vec3<f32>(1.65, 1.72, 1.88) * moon_disc;

    return vec4<f32>(sky, 1.0);
}
"#;

const WORLD_SHADER_BODY: &str = r#"
@group(0) @binding(0)
var<uniform> u: Uniforms;
@group(0) @binding(1)
var shadow_tex: texture_depth_2d;
@group(0) @binding(2)
var shadow_samp: sampler_comparison;

struct WorldIn {
    @location(0) pos: vec3<f32>,
    @location(1) normal: vec3<f32>,
    @location(2) uv: vec2<f32>,
    @location(3) color: vec3<f32>,
    @location(4) material: f32,
};

struct WorldOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) world_pos: vec3<f32>,
    @location(1) world_normal: vec3<f32>,
    @location(2) uv: vec2<f32>,
    @location(3) color: vec3<f32>,
    @location(4) material: f32,
};

@vertex
fn vs_world(in: WorldIn) -> WorldOut {
    let t = u.cam_pos_time.w * u.cam_forward.w;
    var p = in.pos;
    var n = normalize(in.normal);

    // Real vertex displacement driven by multi-octave FBM & wind/turbulence.
    if (in.material < 0.5) {
        let disp = (fbm3(vec3<f32>(p.x * 0.35, 0.0, p.z * 0.35)) - 0.5) * 0.34;
        p.y = p.y + disp;
    } else if (in.material < 1.5) {
        let ridge = (fbm3(p * 3.1) - 0.5) * 0.048;
        p = p + n * ridge;
    } else if (in.material > 3.5 && in.material < 4.5) {
        let sway = sin(t * 1.4 + p.z * 0.5 + p.y * 0.3) * 0.09;
        let lump = (fbm3(p * 2.2) - 0.5) * 0.14;
        p = p + n * lump + vec3<f32>(sway, sway * 0.25, sway * 0.5);
    } else if (in.material > 6.5) {
        let phase = in.color.b * 31.0;
        p = p + vec3<f32>(0.26 * sin(phase + t * 1.35),
            0.16 * cos(phase * 1.8 + t * 1.65), 0.21 * sin(t + phase * 2.5));
    } else if (in.material > 5.5) {
        // Turbulent flickering torch flame displacement.
        let phase = p.x * 4.3 + p.z * 3.7;
        let h = clamp(fract(p.y * 1.4), 0.0, 1.0);
        p.x = p.x + sin(t * 9.5 + phase) * 0.055 * h;
        p.z = p.z + cos(t * 7.8 + phase * 1.4) * 0.042 * h;
        p.y = p.y + sin(t * 13.0 + phase) * 0.032;
    }

    var out: WorldOut;
    out.clip_pos = u.view_proj * vec4<f32>(p, 1.0);
    out.world_pos = p;
    out.world_normal = n;
    out.uv = in.uv;
    out.color = in.color;
    out.material = in.material;
    return out;
}

@fragment
fn fs_world(in: WorldOut) -> @location(0) vec4<f32> {
    if (u.params.z > 0.5 && in.world_pos.y < -0.03) {
        discard;
    }

    let cam_pos = u.cam_pos_time.xyz;
    let t = u.cam_pos_time.w * u.cam_forward.w;
    let view_dir = normalize(cam_pos - in.world_pos);
    let moon_dir = normalize(vec3<f32>(-0.19, 0.29, -0.94));
    let torch_color = vec3<f32>(1.0, 0.55, 0.18);
    let house_color = vec3<f32>(1.0, 0.78, 0.42);

    // HDR Emissive stilt-house windows & hanging porch lantern (feeds Bloom pass).
    if (in.material > 4.5 && in.material < 5.5) {
        let pulse = 0.94 + 0.06 * sin(t * 2.6 + in.world_pos.x * 1.8);
        let grain = 0.88 + 0.18 * fbm2(in.uv * 8.0);
        let emissive = in.color * (4.1 * pulse * grain);
        return vec4<f32>(apply_volumetric_fog(emissive, in.world_pos, u, shadow_tex, shadow_samp), 1.0);
    }

    if (in.material > 6.5) {
        let glow = 0.5 + 0.5 * sin(2.7 * t + in.color.b * 31.0);
        return vec4<f32>(vec3<f32>(1.0, 0.87, 0.28) * (0.24 + 6.2 * glow * glow), 1.0);
    }

    // HDR Emissive flickering torch flames (feeds Bloom pass).
    if (in.material > 5.5) {
        let flick = 0.82 + 0.18 * sin(t * 14.0 + in.world_pos.x * 6.0 + in.world_pos.z * 5.0);
        let core = mix(vec3<f32>(1.0, 0.32, 0.04), vec3<f32>(1.0, 0.94, 0.54), flick);
        let emissive = core * (6.2 * flick);
        return vec4<f32>(apply_volumetric_fog(emissive, in.world_pos, u, shadow_tex, shadow_samp), 1.0);
    }

    // Procedural textures & animated surface normals per material.
    var albedo = in.color;
    var n = normalize(in.world_normal);
    var roughness = 0.82;
    var sss_strength = 0.0;

    if (in.material < 0.5) {
        // Mudbanks, mossy shore & damp riverbed pebbles.
        let p = in.world_pos.xz;
        let tex_n = fbm2(p * 1.8);
        let pebble = noise2(p * 9.5);
        albedo = albedo * (0.72 + 0.45 * tex_n + 0.18 * pebble);
        let wet = smoothstep(0.65, 0.02, in.world_pos.y);
        roughness = mix(0.88, 0.22, wet);
        // Subtle animated moisture sheen ripple on muddy bank edges.
        let rx = sin(p.x * 4.8 + t * 1.2) * 0.04 * wet;
        let rz = cos(p.y * 4.8 - t * 1.0) * 0.04 * wet;
        n = normalize(n + vec3<f32>(rx + (tex_n - 0.5) * 0.22, 0.0, rz + (pebble - 0.5) * 0.18));
    } else if (in.material < 1.5) {
        // Deeply furrowed fibrous mangrove bark.
        let furrow = sin(in.uv.x * 42.0 + fbm3(in.world_pos * 2.4) * 5.2) * 0.5 + 0.5;
        let moss_patch = smoothstep(0.55, 0.78, fbm3(in.world_pos * 1.4)) * smoothstep(0.2, 0.9, n.y + 0.35);
        albedo = mix(albedo * (0.68 + 0.52 * furrow), vec3<f32>(0.075, 0.155, 0.082), moss_patch * 0.65);
        n = normalize(n + vec3<f32>((furrow - 0.5) * 0.28, 0.0, (furrow - 0.5) * 0.28));
        roughness = 0.86;
    } else if (in.material < 2.5) {
        // Hand-sawn timber planks with woodgrain & seams.
        let plank_uv = in.world_pos.xz * 2.5 + in.world_pos.xy * 2.0;
        let grain = fbm2(vec2<f32>(plank_uv.x * 1.6, plank_uv.y * 9.0));
        let seam = smoothstep(0.04, 0.12, abs(fract(plank_uv.y * 0.8) - 0.5) * 2.0);
        albedo = albedo * (0.66 + 0.48 * grain) * mix(0.62, 1.0, seam);
        n = normalize(n + vec3<f32>((grain - 0.5) * 0.14, 0.0, (1.0 - seam) * 0.18));
        roughness = 0.64;
    } else if (in.material < 3.5) {
        // Layered woven reed thatch roof with warm SSS along eaves.
        let reed = fbm2(vec2<f32>(in.world_pos.z * 7.5, in.world_pos.x * 3.0 + in.world_pos.y * 4.5));
        albedo = albedo * (0.68 + 0.56 * reed);
        n = normalize(n + vec3<f32>((reed - 0.5) * 0.22, 0.0, (reed - 0.5) * 0.22));
        roughness = 0.92;
        sss_strength = 0.28;
    } else {
        // Canopy foliage domes with animated wind micro-normals & subsurface scattering.
        let leaf_tex = fbm3(in.world_pos * 4.2 + vec3<f32>(t * 0.15, 0.0, t * 0.12));
        albedo = albedo * (0.68 + 0.62 * leaf_tex);
        let flutter = vec3<f32>(
            sin(t * 2.8 + in.world_pos.x * 3.1) * 0.12,
            0.0,
            cos(t * 2.4 + in.world_pos.z * 2.7) * 0.12,
        );
        n = normalize(n + flutter + vec3<f32>(leaf_tex - 0.5, 0.0, leaf_tex - 0.5) * 0.22);
        roughness = 0.58;
        sss_strength = 0.78;
    }

    let shadow = sample_soft_shadow(u.light_view_proj, in.world_pos, shadow_tex, shadow_samp);
    let hemi = n.y * 0.5 + 0.5;
    let ambient = mix(vec3<f32>(0.020, 0.028, 0.042), vec3<f32>(0.085, 0.125, 0.195), hemi);
    let moon_ndotl = max(dot(n, moon_dir), 0.0);
    let moon_half = normalize(moon_dir + view_dir);
    let spec_pow = mix(8.0, 64.0, 1.0 - roughness);
    let moon_spec = pow(max(dot(n, moon_half), 0.0), spec_pow) * (1.0 - roughness) * 0.35;

    var lit = albedo * ambient + (albedo * vec3<f32>(0.24, 0.32, 0.46) * moon_ndotl + vec3<f32>(0.55, 0.68, 0.88) * moon_spec) * shadow;

    // Back-lit subsurface scattering through mangrove leaves & thatch.
    if (sss_strength > 0.01) {
        let moon_sss = pow(clamp(dot(view_dir, -moon_dir + n * 0.45), 0.0, 1.0), 3.0);
        lit = lit + albedo * vec3<f32>(0.18, 0.42, 0.36) * (moon_sss * sss_strength * shadow * 0.9);
    }

    // Dynamic warm flickering torch & stilt-house lighting with SSS translucency.
    for (var i: i32 = 0; i < 4; i = i + 1) {
        let lpos = u.lights[i].xyz;
        let lint = u.lights[i].w;
        let to_l = lpos - in.world_pos;
        let d = length(to_l);
        let ldir = to_l / max(d, 0.001);
        let atten = lint / (1.0 + d * d * 0.068);
        let ndotl = max(dot(n, ldir), 0.0);
        let wrap = max(ndotl * 0.80 + 0.20, 0.0);
        let lcol = select(torch_color, house_color, i == 3);
        let lh = normalize(ldir + view_dir);
        let lspec = pow(max(dot(n, lh), 0.0), spec_pow) * (1.0 - roughness) * 0.42;
        lit = lit + (albedo * lcol * (wrap * 1.48) + lcol * lspec) * atten;

        if (sss_strength > 0.01) {
            let l_sss = pow(clamp(dot(view_dir, -ldir + n * 0.40), 0.0, 1.0), 2.8);
            lit = lit + albedo * lcol * (l_sss * sss_strength * atten * 1.65);
        }
    }

    return vec4<f32>(apply_volumetric_fog(lit, in.world_pos, u, shadow_tex, shadow_samp), 1.0);
}
"#;

const FOLIAGE_SHADER_BODY: &str = r#"
@group(0) @binding(0)
var<uniform> u: Uniforms;
@group(0) @binding(1)
var shadow_tex: texture_depth_2d;
@group(0) @binding(2)
var shadow_samp: sampler_comparison;

struct InstIn {
    @location(0) local_pos: vec3<f32>,
    @location(1) local_uv: vec2<f32>,
    @location(5) pos_scale: vec4<f32>,
    @location(6) rot_wind: vec4<f32>,
    @location(7) tint_kind: vec4<f32>,
};

struct FoliageOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) world_pos: vec3<f32>,
    @location(1) world_normal: vec3<f32>,
    @location(2) uv: vec2<f32>,
    @location(3) tint: vec3<f32>,
    @location(4) kind: f32,
};

@vertex
fn vs_foliage(in: InstIn) -> FoliageOut {
    let t = u.cam_pos_time.w * u.cam_forward.w;
    let sway_amp = select(0.085, 0.14, in.tint_kind.w > 0.5);
    let sway = sin(t * 2.1 + in.rot_wind.w) * sway_amp * in.local_uv.y;
    let flutter = cos(t * 3.7 + in.rot_wind.w * 1.9 + in.local_pos.x * 4.0) * 0.03 * in.local_uv.y;

    let scaled = in.local_pos * in.pos_scale.w;
    let rotated = rot_euler(scaled, in.rot_wind.xyz);
    let world_p = in.pos_scale.xyz + rotated + vec3<f32>(sway, flutter, sway * 0.55);
    let world_n = normalize(rot_euler(vec3<f32>(0.0, 0.25, 1.0), in.rot_wind.xyz));

    var out: FoliageOut;
    out.clip_pos = u.view_proj * vec4<f32>(world_p, 1.0);
    out.world_pos = world_p;
    out.world_normal = world_n;
    out.uv = in.local_uv;
    out.tint = in.tint_kind.xyz;
    out.kind = in.tint_kind.w;
    return out;
}

@fragment
fn fs_foliage(in: FoliageOut) -> @location(0) vec4<f32> {
    if (u.params.z > 0.5 && in.world_pos.y < -0.03) {
        discard;
    }
    let alpha = foliage_alpha(in.uv, in.kind);
    if (alpha < 0.42) {
        discard;
    }

    let cam_pos = u.cam_pos_time.xyz;
    let t = u.cam_pos_time.w * u.cam_forward.w;
    let view_dir = normalize(cam_pos - in.world_pos);
    let moon_dir = normalize(vec3<f32>(-0.19, 0.29, -0.94));
    let torch_color = vec3<f32>(1.0, 0.55, 0.18);
    let house_color = vec3<f32>(1.0, 0.78, 0.42);

    // Vein variation + animated wind normal flutter.
    let vein = 0.80 + 0.28 * sin(in.uv.y * 34.0 - abs(in.uv.x - 0.5) * 28.0);
    let albedo = in.tint * vein * (0.85 + 0.25 * fbm2(in.uv * 6.0));
    let n = normalize(
        in.world_normal
        + vec3<f32>(sin(t * 3.1 + in.world_pos.x * 2.5) * 0.16, 0.0, cos(t * 2.6 + in.world_pos.z * 2.2) * 0.16)
    );

    let shadow = sample_soft_shadow(u.light_view_proj, in.world_pos, shadow_tex, shadow_samp);
    let moon_ndotl = abs(dot(n, moon_dir));
    let moon_sss = pow(clamp(dot(view_dir, -moon_dir), 0.0, 1.0), 2.5);
    var lit = albedo * (vec3<f32>(0.055, 0.095, 0.140) + vec3<f32>(0.24, 0.34, 0.46) * moon_ndotl * shadow);
    lit = lit + albedo * vec3<f32>(0.18, 0.46, 0.35) * (moon_sss * shadow * 0.95);

    for (var i: i32 = 0; i < 4; i = i + 1) {
        let lpos = u.lights[i].xyz;
        let lint = u.lights[i].w;
        let to_l = lpos - in.world_pos;
        let d = length(to_l);
        let ldir = to_l / max(d, 0.001);
        let atten = lint / (1.0 + d * d * 0.072);
        let lcol = select(torch_color, house_color, i == 3);
        let ndotl = abs(dot(n, ldir)) * 0.65 + 0.35;
        let sss = pow(clamp(dot(view_dir, -ldir), 0.0, 1.0), 2.2);
        lit = lit + albedo * lcol * (ndotl + sss * 1.45) * atten;
    }

    return vec4<f32>(apply_volumetric_fog(lit, in.world_pos, u, shadow_tex, shadow_samp), 1.0);
}
"#;

const WATER_SHADER_BODY: &str = r#"
@group(0) @binding(0)
var<uniform> u: Uniforms;
@group(0) @binding(1)
var shadow_tex: texture_depth_2d;
@group(0) @binding(2)
var shadow_samp: sampler_comparison;
@group(0) @binding(3)
var refl_tex: texture_2d<f32>;
@group(0) @binding(4)
var linear_samp: sampler;

struct WaterIn {
    @location(0) pos: vec3<f32>,
    @location(1) uv: vec2<f32>,
};

struct WaterOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) world_pos: vec3<f32>,
    @location(1) refl_clip: vec4<f32>,
};

fn water_height(xz: vec2<f32>, t: f32) -> f32 {
    let w1 = sin(xz.x * 0.56 + xz.y * 0.32 + t * 1.05) * 0.052;
    let w2 = cos(xz.x * 0.94 - xz.y * 0.68 + t * 1.42) * 0.032;
    let w3 = sin(xz.x * 1.82 + xz.y * 1.45 - t * 1.95) * 0.018;
    let w4 = cos(xz.x * 3.10 - xz.y * 2.65 + t * 2.40) * 0.010;
    return w1 + w2 + w3 + w4;
}

fn water_normal(xz: vec2<f32>, t: f32) -> vec3<f32> {
    let eps = 0.06;
    let h0 = water_height(xz, t);
    let hx = water_height(xz + vec2<f32>(eps, 0.0), t);
    let hz = water_height(xz + vec2<f32>(0.0, eps), t);
    let micro_x = (fbm2(xz * 2.4 + vec2<f32>(t * 0.35, -t * 0.22)) - 0.5) * 0.075;
    let micro_z = (fbm2(xz * 2.4 + vec2<f32>(-t * 0.28, t * 0.31) + vec2<f32>(9.1, 3.7)) - 0.5) * 0.075;
    return normalize(vec3<f32>(-(hx - h0) / eps + micro_x, 1.0, -(hz - h0) / eps + micro_z));
}

@vertex
fn vs_water(in: WaterIn) -> WaterOut {
    let t = u.cam_pos_time.w * u.cam_forward.w;
    var p = in.pos;
    p.y = p.y + water_height(p.xz, t);

    var out: WaterOut;
    out.clip_pos = u.view_proj * vec4<f32>(p, 1.0);
    out.world_pos = p;
    out.refl_clip = u.refl_view_proj * vec4<f32>(in.pos.x, 0.0, in.pos.z, 1.0);
    return out;
}

@fragment
fn fs_water(in: WaterOut) -> @location(0) vec4<f32> {
    let cam_pos = u.cam_pos_time.xyz;
    let t = u.cam_pos_time.w * u.cam_forward.w;
    let view_dir = normalize(cam_pos - in.world_pos);
    let n = water_normal(in.world_pos.xz, t);
    let ndotv = max(dot(n, view_dir), 0.0);
    let fresnel = 0.05 + 0.95 * pow(1.0 - ndotv, 4.2);

    // Real planar reflection texture lookup perturbed by animated wave normals.
    let refl_ndc = in.refl_clip.xy / max(in.refl_clip.w, 0.0001);
    let raw_uv = vec2<f32>(refl_ndc.x * 0.5 + 0.5, 0.5 - refl_ndc.y * 0.5);
    let dist_uv = clamp(raw_uv + n.xz * 0.042, vec2<f32>(0.002), vec2<f32>(0.998));
    let planar_refl = textureSampleLevel(refl_tex, linear_samp, dist_uv, 0.0).rgb;

    let shadow = sample_soft_shadow(u.light_view_proj, in.world_pos, shadow_tex, shadow_samp);
    let deep_col = vec3<f32>(0.012, 0.084, 0.085);
    var col = mix(deep_col, planar_refl * 0.92, clamp(fresnel * 1.18 + 0.16, 0.0, 0.96));

    // Crisp moonlight sparkle across displaced capillary ripples.
    let moon_dir = normalize(vec3<f32>(-0.19, 0.29, -0.94));
    let mh = normalize(moon_dir + view_dir);
    let moon_spec = pow(max(dot(n, mh), 0.0), 120.0) * shadow;
    col = col + vec3<f32>(0.90, 0.96, 1.15) * (moon_spec * 1.65);

    // Shimmering HDR golden torch & house-window specular columns.
    let torch_col = vec3<f32>(1.0, 0.55, 0.18);
    let house_col = vec3<f32>(1.0, 0.78, 0.42);
    for (var i: i32 = 0; i < 4; i = i + 1) {
        let lpos = u.lights[i].xyz;
        let lint = u.lights[i].w;
        let to_l = lpos - in.world_pos;
        let d = length(to_l);
        let ldir = to_l / max(d, 0.001);
        let atten = lint / (1.0 + d * d * 0.052);
        let h = normalize(ldir + view_dir);
        let spec = pow(max(dot(n, h), 0.0), 42.0);
        let lcol = select(torch_color_safe(torch_col), house_col, i == 3);
        col = col + lcol * (spec * atten * 1.85);
    }

    return vec4<f32>(apply_volumetric_fog(col, in.world_pos, u, shadow_tex, shadow_samp), 1.0);
}

fn torch_color_safe(c: vec3<f32>) -> vec3<f32> {
    return c;
}
"#;

const POST_WGSL: &str = r#"
struct Uniforms {
    view_proj: mat4x4<f32>,
    refl_view_proj: mat4x4<f32>,
    light_view_proj: mat4x4<f32>,
    cam_pos_time: vec4<f32>,
    cam_right: vec4<f32>,
    cam_up: vec4<f32>,
    cam_forward: vec4<f32>,
    params: vec4<f32>,
    lights: array<vec4<f32>, 4>,
    fog_params: vec4<f32>,
};

@group(0) @binding(0)
var<uniform> u: Uniforms;
@group(0) @binding(1)
var tex_primary: texture_2d<f32>;
@group(0) @binding(2)
var tex_secondary: texture_2d<f32>;
@group(0) @binding(3)
var linear_samp: sampler;

struct PostOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_post(@builtin(vertex_index) vid: u32) -> PostOut {
    var pos = array<vec2<f32>, 3>(
        vec2<f32>(-1.0, -1.0),
        vec2<f32>( 3.0, -1.0),
        vec2<f32>(-1.0,  3.0),
    );
    let p = pos[vid];
    var out: PostOut;
    out.clip_pos = vec4<f32>(p, 0.0, 1.0);
    out.uv = vec2<f32>(p.x * 0.5 + 0.5, 0.5 - p.y * 0.5);
    return out;
}

fn bright_extract(c: vec3<f32>) -> vec3<f32> {
    let lum = dot(c, vec3<f32>(0.2126, 0.7152, 0.0722));
    let knee = smoothstep(0.85, 2.2, lum);
    return c * knee;
}

@fragment
fn fs_bloom_h(in: PostOut) -> @location(0) vec4<f32> {
    let dims = vec2<f32>(textureDimensions(tex_primary));
    let step_u = vec2<f32>(1.8 / max(dims.x, 1.0), 0.0);
    let weights = array<f32, 5>(0.227027, 0.1945946, 0.1216216, 0.054054, 0.016216);
    var acc = bright_extract(textureSampleLevel(tex_primary, linear_samp, in.uv, 0.0).rgb) * weights[0];
    for (var i: i32 = 1; i < 5; i = i + 1) {
        let off = step_u * f32(i);
        acc = acc + bright_extract(textureSampleLevel(tex_primary, linear_samp, clamp(in.uv + off, vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb) * weights[i];
        acc = acc + bright_extract(textureSampleLevel(tex_primary, linear_samp, clamp(in.uv - off, vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb) * weights[i];
    }
    return vec4<f32>(acc, 1.0);
}

@fragment
fn fs_bloom_v(in: PostOut) -> @location(0) vec4<f32> {
    let dims = vec2<f32>(textureDimensions(tex_primary));
    let step_v = vec2<f32>(0.0, 1.8 / max(dims.y, 1.0));
    let weights = array<f32, 5>(0.227027, 0.1945946, 0.1216216, 0.054054, 0.016216);
    var acc = textureSampleLevel(tex_primary, linear_samp, in.uv, 0.0).rgb * weights[0];
    for (var i: i32 = 1; i < 5; i = i + 1) {
        let off = step_v * f32(i);
        acc = acc + textureSampleLevel(tex_primary, linear_samp, clamp(in.uv + off, vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * weights[i];
        acc = acc + textureSampleLevel(tex_primary, linear_samp, clamp(in.uv - off, vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * weights[i];
    }
    return vec4<f32>(acc, 1.0);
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
fn fs_composite(in: PostOut) -> @location(0) vec4<f32> {
    let hdr = textureSampleLevel(tex_primary, linear_samp, clamp(in.uv, vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb;
    let bloom = textureSampleLevel(tex_secondary, linear_samp, clamp(in.uv, vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb;
    let combined = (hdr + bloom * u.fog_params.z) * u.fog_params.w;
    var mapped = aces_tonemap(combined);

    let vig_d = length((in.uv - vec2<f32>(0.5)) * vec2<f32>(1.12, 1.04));
    let vig = 1.0 - smoothstep(0.35, 1.12, vig_d);
    mapped = mapped * mix(0.76, 1.0, vig);

    // Smooth fade to warm paper (#FAF8F0) over 4.0s -> 5.0s, zero text or branding.
    let ochre_stone = vec3<f32>(0.9804, 0.9725, 0.9412);
    let dissolve = clamp(u.params.x, 0.0, 1.0);
    return vec4<f32>(mix(mapped, ochre_stone, dissolve), 1.0);
}
"#;

struct RenderTargets {
    width: u32,
    height: u32,
    main_hdr_view: wgpu::TextureView,
    main_depth_view: wgpu::TextureView,
    refl_hdr_view: wgpu::TextureView,
    refl_depth_view: wgpu::TextureView,
    bloom_ping_view: wgpu::TextureView,
    bloom_pong_view: wgpu::TextureView,
    water_bg: wgpu::BindGroup,
    bloom_h_bg: wgpu::BindGroup,
    bloom_v_bg: wgpu::BindGroup,
    composite_bg: wgpu::BindGroup,
}

/// Dedicated 5-pass HDR PBR RenderGraph running directly on `egui_wgpu`'s native `wgpu 30`
/// device (Metal on macOS, Vulkan on Linux/NVIDIA, DirectX 12 / Vulkan on Windows/NVIDIA).
pub struct MangroveRenderEngine {
    shadow_world_pipeline: wgpu::RenderPipeline,
    shadow_inst_pipeline: wgpu::RenderPipeline,
    sky_pipeline: wgpu::RenderPipeline,
    world_pipeline: wgpu::RenderPipeline,
    foliage_pipeline: wgpu::RenderPipeline,
    water_pipeline: wgpu::RenderPipeline,
    bloom_h_pipeline: wgpu::RenderPipeline,
    bloom_v_pipeline: wgpu::RenderPipeline,
    composite_pipeline: wgpu::RenderPipeline,

    uniform_buffer: wgpu::Buffer,
    refl_uniform_buffer: wgpu::Buffer,
    world_vbuf: wgpu::Buffer,
    world_ibuf: wgpu::Buffer,
    world_index_count: u32,
    water_vbuf: wgpu::Buffer,
    water_ibuf: wgpu::Buffer,
    water_index_count: u32,
    card_vbuf: wgpu::Buffer,
    card_ibuf: wgpu::Buffer,
    card_index_count: u32,
    foliage_instance_buf: wgpu::Buffer,
    foliage_instance_count: u32,

    shadow_view: wgpu::TextureView,
    shadow_sampler: wgpu::Sampler,
    linear_sampler: wgpu::Sampler,

    shadow_bg: wgpu::BindGroup,
    scene_bg: wgpu::BindGroup,
    refl_scene_bg: wgpu::BindGroup,

    water_bgl: wgpu::BindGroupLayout,
    post_bgl: wgpu::BindGroupLayout,
    targets: RenderTargets,
}

impl MangroveRenderEngine {
    pub fn new(
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        surface_format: wgpu::TextureFormat,
        width: u32,
        height: u32,
        scene: &ScenePackage,
    ) -> Self {
        let world_vbuf = create_uploaded_buffer(
            device,
            queue,
            "engine.world.vbuf",
            wgpu::BufferUsages::VERTEX,
            bytemuck::cast_slice(&scene.world_vertices),
        );
        let world_ibuf = create_uploaded_buffer(
            device,
            queue,
            "engine.world.ibuf",
            wgpu::BufferUsages::INDEX,
            bytemuck::cast_slice(&scene.world_indices),
        );
        let water_vbuf = create_uploaded_buffer(
            device,
            queue,
            "engine.water.vbuf",
            wgpu::BufferUsages::VERTEX,
            bytemuck::cast_slice(&scene.water_vertices),
        );
        let water_ibuf = create_uploaded_buffer(
            device,
            queue,
            "engine.water.ibuf",
            wgpu::BufferUsages::INDEX,
            bytemuck::cast_slice(&scene.water_indices),
        );
        let card_vbuf = create_uploaded_buffer(
            device,
            queue,
            "engine.card.vbuf",
            wgpu::BufferUsages::VERTEX,
            bytemuck::cast_slice(&scene.card_vertices),
        );
        let card_ibuf = create_uploaded_buffer(
            device,
            queue,
            "engine.card.ibuf",
            wgpu::BufferUsages::INDEX,
            bytemuck::cast_slice(&scene.card_indices),
        );
        let foliage_instance_buf = create_uploaded_buffer(
            device,
            queue,
            "engine.foliage.inst",
            wgpu::BufferUsages::VERTEX,
            bytemuck::cast_slice(&scene.foliage_instances),
        );

        let uniform_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("engine.uniforms.main"),
            size: size_of::<SceneUniforms>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let refl_uniform_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("engine.uniforms.refl"),
            size: size_of::<SceneUniforms>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let shadow_tex = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("engine.shadow.depth"),
            size: wgpu::Extent3d {
                width: SHADOW_MAP_SIZE,
                height: SHADOW_MAP_SIZE,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Depth32Float,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::TEXTURE_BINDING,
            view_formats: &[],
        });
        let shadow_view = shadow_tex.create_view(&wgpu::TextureViewDescriptor::default());

        let shadow_sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("engine.shadow.sampler"),
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            mipmap_filter: wgpu::MipmapFilterMode::Nearest,
            compare: Some(wgpu::CompareFunction::LessEqual),
            ..Default::default()
        });
        let linear_sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("engine.linear.sampler"),
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            mipmap_filter: wgpu::MipmapFilterMode::Nearest,
            ..Default::default()
        });

        let shadow_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("engine.shadow.bgl"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::VERTEX,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            }],
        });
        let shadow_bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("engine.shadow.bg"),
            layout: &shadow_bgl,
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: uniform_buffer.as_entire_binding(),
            }],
        });

        let scene_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("engine.scene.bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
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
                        sample_type: wgpu::TextureSampleType::Depth,
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Comparison),
                    count: None,
                },
            ],
        });
        let scene_bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("engine.scene.bg.main"),
            layout: &scene_bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: uniform_buffer.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&shadow_view),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::Sampler(&shadow_sampler),
                },
            ],
        });
        let refl_scene_bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("engine.scene.bg.refl"),
            layout: &scene_bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: refl_uniform_buffer.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&shadow_view),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::Sampler(&shadow_sampler),
                },
            ],
        });

        let water_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("engine.water.bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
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
                        sample_type: wgpu::TextureSampleType::Depth,
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Comparison),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 3,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 4,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });

        let post_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("engine.post.bgl"),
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
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 3,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });

        let hdr_format = wgpu::TextureFormat::Rgba16Float;
        let depth_format = wgpu::TextureFormat::Depth24Plus;

        let shadow_src = format!("{COMMON_WGSL}\n{SHADOW_SHADER_BODY}");
        let shadow_mod = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("engine.shadow.wgsl"),
            source: wgpu::ShaderSource::Wgsl(shadow_src.into()),
        });
        let shadow_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("engine.shadow.layout"),
            bind_group_layouts: &[Some(&shadow_bgl)],
            immediate_size: 0,
        });

        let shadow_world_pipeline =
            device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: Some("engine.shadow.world"),
                layout: Some(&shadow_layout),
                vertex: wgpu::VertexState {
                    module: &shadow_mod,
                    entry_point: Some("vs_shadow_world"),
                    compilation_options: wgpu::PipelineCompilationOptions::default(),
                    buffers: &[Some(EngineVertex::layout())],
                },
                fragment: None,
                primitive: tri_list_primitive(),
                depth_stencil: Some(wgpu::DepthStencilState {
                    format: wgpu::TextureFormat::Depth32Float,
                    depth_write_enabled: Some(true),
                    depth_compare: Some(wgpu::CompareFunction::LessEqual),
                    stencil: wgpu::StencilState::default(),
                    bias: wgpu::DepthBiasState {
                        constant: 2,
                        slope_scale: 2.0,
                        clamp: 0.0,
                    },
                }),
                multisample: wgpu::MultisampleState::default(),
                multiview_mask: None,
                cache: None,
            });

        let shadow_inst_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("engine.shadow.inst"),
            layout: Some(&shadow_layout),
            vertex: wgpu::VertexState {
                module: &shadow_mod,
                entry_point: Some("vs_shadow_instanced"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[Some(WaterVertex::layout()), Some(FoliageInstance::layout())],
            },
            fragment: Some(wgpu::FragmentState {
                module: &shadow_mod,
                entry_point: Some("fs_shadow_alpha"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[],
            }),
            primitive: tri_list_primitive(),
            depth_stencil: Some(wgpu::DepthStencilState {
                format: wgpu::TextureFormat::Depth32Float,
                depth_write_enabled: Some(true),
                depth_compare: Some(wgpu::CompareFunction::LessEqual),
                stencil: wgpu::StencilState::default(),
                bias: wgpu::DepthBiasState {
                    constant: 2,
                    slope_scale: 2.0,
                    clamp: 0.0,
                },
            }),
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        let scene_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("engine.scene.layout"),
            bind_group_layouts: &[Some(&scene_bgl)],
            immediate_size: 0,
        });

        let sky_mod = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("engine.sky.wgsl"),
            source: wgpu::ShaderSource::Wgsl(format!("{COMMON_WGSL}\n{SKY_SHADER_BODY}").into()),
        });
        let sky_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("engine.sky.pipeline"),
            layout: Some(&scene_layout),
            vertex: wgpu::VertexState {
                module: &sky_mod,
                entry_point: Some("vs_sky"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[],
            },
            fragment: Some(wgpu::FragmentState {
                module: &sky_mod,
                entry_point: Some("fs_sky"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[Some(opaque_target(hdr_format))],
            }),
            primitive: tri_list_primitive(),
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

        let world_mod = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("engine.world.wgsl"),
            source: wgpu::ShaderSource::Wgsl(format!("{COMMON_WGSL}\n{WORLD_SHADER_BODY}").into()),
        });
        let world_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("engine.world.pipeline"),
            layout: Some(&scene_layout),
            vertex: wgpu::VertexState {
                module: &world_mod,
                entry_point: Some("vs_world"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[Some(EngineVertex::layout())],
            },
            fragment: Some(wgpu::FragmentState {
                module: &world_mod,
                entry_point: Some("fs_world"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[Some(opaque_target(hdr_format))],
            }),
            primitive: tri_list_primitive(),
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

        let foliage_mod = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("engine.foliage.wgsl"),
            source: wgpu::ShaderSource::Wgsl(
                format!("{COMMON_WGSL}\n{FOLIAGE_SHADER_BODY}").into(),
            ),
        });
        let foliage_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("engine.foliage.pipeline"),
            layout: Some(&scene_layout),
            vertex: wgpu::VertexState {
                module: &foliage_mod,
                entry_point: Some("vs_foliage"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[Some(WaterVertex::layout()), Some(FoliageInstance::layout())],
            },
            fragment: Some(wgpu::FragmentState {
                module: &foliage_mod,
                entry_point: Some("fs_foliage"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[Some(opaque_target(hdr_format))],
            }),
            primitive: tri_list_primitive(),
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

        let water_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("engine.water.layout"),
            bind_group_layouts: &[Some(&water_bgl)],
            immediate_size: 0,
        });
        let water_mod = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("engine.water.wgsl"),
            source: wgpu::ShaderSource::Wgsl(format!("{COMMON_WGSL}\n{WATER_SHADER_BODY}").into()),
        });
        let water_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("engine.water.pipeline"),
            layout: Some(&water_layout),
            vertex: wgpu::VertexState {
                module: &water_mod,
                entry_point: Some("vs_water"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[Some(WaterVertex::layout())],
            },
            fragment: Some(wgpu::FragmentState {
                module: &water_mod,
                entry_point: Some("fs_water"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[Some(opaque_target(hdr_format))],
            }),
            primitive: tri_list_primitive(),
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

        let post_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("engine.post.layout"),
            bind_group_layouts: &[Some(&post_bgl)],
            immediate_size: 0,
        });
        let post_mod = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("engine.post.wgsl"),
            source: wgpu::ShaderSource::Wgsl(POST_WGSL.into()),
        });

        let bloom_h_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("engine.bloom.h"),
            layout: Some(&post_layout),
            vertex: wgpu::VertexState {
                module: &post_mod,
                entry_point: Some("vs_post"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[],
            },
            fragment: Some(wgpu::FragmentState {
                module: &post_mod,
                entry_point: Some("fs_bloom_h"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[Some(opaque_target(hdr_format))],
            }),
            primitive: tri_list_primitive(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        let bloom_v_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("engine.bloom.v"),
            layout: Some(&post_layout),
            vertex: wgpu::VertexState {
                module: &post_mod,
                entry_point: Some("vs_post"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[],
            },
            fragment: Some(wgpu::FragmentState {
                module: &post_mod,
                entry_point: Some("fs_bloom_v"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[Some(opaque_target(hdr_format))],
            }),
            primitive: tri_list_primitive(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        let composite_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("engine.composite"),
            layout: Some(&post_layout),
            vertex: wgpu::VertexState {
                module: &post_mod,
                entry_point: Some("vs_post"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[],
            },
            fragment: Some(wgpu::FragmentState {
                module: &post_mod,
                entry_point: Some("fs_composite"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[Some(wgpu::ColorTargetState {
                    format: surface_format,
                    blend: Some(wgpu::BlendState::REPLACE),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
            }),
            primitive: tri_list_primitive(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        let targets = create_render_targets(
            device,
            &water_bgl,
            &post_bgl,
            &uniform_buffer,
            &shadow_view,
            &shadow_sampler,
            &linear_sampler,
            hdr_format,
            depth_format,
            width,
            height,
        );

        Self {
            shadow_world_pipeline,
            shadow_inst_pipeline,
            sky_pipeline,
            world_pipeline,
            foliage_pipeline,
            water_pipeline,
            bloom_h_pipeline,
            bloom_v_pipeline,
            composite_pipeline,
            uniform_buffer,
            refl_uniform_buffer,
            world_vbuf,
            world_ibuf,
            world_index_count: scene.world_indices.len() as u32,
            water_vbuf,
            water_ibuf,
            water_index_count: scene.water_indices.len() as u32,
            card_vbuf,
            card_ibuf,
            card_index_count: scene.card_indices.len() as u32,
            foliage_instance_buf,
            foliage_instance_count: scene.foliage_instances.len() as u32,
            shadow_view,
            shadow_sampler,
            linear_sampler,
            shadow_bg,
            scene_bg,
            refl_scene_bg,
            water_bgl,
            post_bgl,
            targets,
        }
    }

    pub fn ensure_size(&mut self, device: &wgpu::Device, width: u32, height: u32) {
        let w = width.clamp(1, MAX_ENGINE_WIDTH);
        let h = height.clamp(1, MAX_ENGINE_HEIGHT);
        if self.targets.width == w && self.targets.height == h {
            return;
        }
        self.targets = create_render_targets(
            device,
            &self.water_bgl,
            &self.post_bgl,
            &self.uniform_buffer,
            &self.shadow_view,
            &self.shadow_sampler,
            &self.linear_sampler,
            wgpu::TextureFormat::Rgba16Float,
            wgpu::TextureFormat::Depth24Plus,
            w,
            h,
        );
    }

    /// Executes Passes 1–4 (Shadow, Planar Reflection, Main HDR Scene, Dual-Pass Bloom).
    pub fn encode_offscreen_passes(
        &self,
        queue: &wgpu::Queue,
        encoder: &mut wgpu::CommandEncoder,
        uniforms: &SceneUniforms,
    ) {
        let refl_uniforms = uniforms.mirrored_for_water_plane();
        queue.write_buffer(&self.uniform_buffer, 0, bytemuck::bytes_of(uniforms));
        queue.write_buffer(
            &self.refl_uniform_buffer,
            0,
            bytemuck::bytes_of(&refl_uniforms),
        );

        // Pass 1: 2048x2048 Shadow Map (displaced world + alpha-cut instanced foliage).
        {
            let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("engine.pass.shadow"),
                color_attachments: &[],
                depth_stencil_attachment: Some(wgpu::RenderPassDepthStencilAttachment {
                    view: &self.shadow_view,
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
            pass.set_bind_group(0, &self.shadow_bg, &[]);
            pass.set_pipeline(&self.shadow_world_pipeline);
            pass.set_vertex_buffer(0, self.world_vbuf.slice(..));
            pass.set_index_buffer(self.world_ibuf.slice(..), wgpu::IndexFormat::Uint32);
            pass.draw_indexed(0..self.world_index_count, 0, 0..1);

            pass.set_pipeline(&self.shadow_inst_pipeline);
            pass.set_vertex_buffer(0, self.card_vbuf.slice(..));
            pass.set_vertex_buffer(1, self.foliage_instance_buf.slice(..));
            pass.set_index_buffer(self.card_ibuf.slice(..), wgpu::IndexFormat::Uint32);
            pass.draw_indexed(0..self.card_index_count, 0, 0..self.foliage_instance_count);
        }

        // Pass 2: Half-res HDR Planar Reflection (mirrored camera across y = 0.0 water plane).
        {
            let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("engine.pass.reflection"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &self.targets.refl_hdr_view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: Some(wgpu::RenderPassDepthStencilAttachment {
                    view: &self.targets.refl_depth_view,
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
            pass.set_bind_group(0, &self.refl_scene_bg, &[]);
            pass.set_pipeline(&self.sky_pipeline);
            pass.draw(0..3, 0..1);

            pass.set_pipeline(&self.world_pipeline);
            pass.set_vertex_buffer(0, self.world_vbuf.slice(..));
            pass.set_index_buffer(self.world_ibuf.slice(..), wgpu::IndexFormat::Uint32);
            pass.draw_indexed(0..self.world_index_count, 0, 0..1);

            pass.set_pipeline(&self.foliage_pipeline);
            pass.set_vertex_buffer(0, self.card_vbuf.slice(..));
            pass.set_vertex_buffer(1, self.foliage_instance_buf.slice(..));
            pass.set_index_buffer(self.card_ibuf.slice(..), wgpu::IndexFormat::Uint32);
            pass.draw_indexed(0..self.card_index_count, 0, 0..self.foliage_instance_count);
        }

        // Pass 3: Full-res HDR Main Scene (Sky + Displaced World + Instanced Alpha-Cut Foliage + Water).
        {
            let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("engine.pass.main"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &self.targets.main_hdr_view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: Some(wgpu::RenderPassDepthStencilAttachment {
                    view: &self.targets.main_depth_view,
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
            pass.set_bind_group(0, &self.scene_bg, &[]);
            pass.set_pipeline(&self.sky_pipeline);
            pass.draw(0..3, 0..1);

            pass.set_pipeline(&self.world_pipeline);
            pass.set_vertex_buffer(0, self.world_vbuf.slice(..));
            pass.set_index_buffer(self.world_ibuf.slice(..), wgpu::IndexFormat::Uint32);
            pass.draw_indexed(0..self.world_index_count, 0, 0..1);

            pass.set_pipeline(&self.foliage_pipeline);
            pass.set_vertex_buffer(0, self.card_vbuf.slice(..));
            pass.set_vertex_buffer(1, self.foliage_instance_buf.slice(..));
            pass.set_index_buffer(self.card_ibuf.slice(..), wgpu::IndexFormat::Uint32);
            pass.draw_indexed(0..self.card_index_count, 0, 0..self.foliage_instance_count);

            pass.set_pipeline(&self.water_pipeline);
            pass.set_bind_group(0, &self.targets.water_bg, &[]);
            pass.set_vertex_buffer(0, self.water_vbuf.slice(..));
            pass.set_index_buffer(self.water_ibuf.slice(..), wgpu::IndexFormat::Uint32);
            pass.draw_indexed(0..self.water_index_count, 0, 0..1);
        }

        // Pass 4a: Half-res HDR Bloom Extract + Horizontal Gaussian Blur.
        {
            let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("engine.pass.bloom.h"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &self.targets.bloom_ping_view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });
            pass.set_pipeline(&self.bloom_h_pipeline);
            pass.set_bind_group(0, &self.targets.bloom_h_bg, &[]);
            pass.draw(0..3, 0..1);
        }

        // Pass 4b: Half-res HDR Bloom Vertical Gaussian Blur.
        {
            let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("engine.pass.bloom.v"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &self.targets.bloom_pong_view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });
            pass.set_pipeline(&self.bloom_v_pipeline);
            pass.set_bind_group(0, &self.targets.bloom_v_bg, &[]);
            pass.draw(0..3, 0..1);
        }
    }

    /// Pass 5: HDR + Bloom Composite, ACES Tonemap, and Fade into the GUI swapchain pass.
    pub fn paint_composite(&self, render_pass: &mut wgpu::RenderPass<'static>) {
        render_pass.set_pipeline(&self.composite_pipeline);
        render_pass.set_bind_group(0, &self.targets.composite_bg, &[]);
        render_pass.draw(0..3, 0..1);
    }
}

/// `egui_wgpu` paint callback wrapper delegating all 5 RenderGraph passes to `MangroveRenderEngine`.
pub struct EnginePaintCallback {
    pub uniforms: SceneUniforms,
    pub target_format: wgpu::TextureFormat,
    pub scene_builder: fn() -> ScenePackage,
}

impl egui_wgpu::CallbackTrait for EnginePaintCallback {
    fn prepare(
        &self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        screen_descriptor: &egui_wgpu::ScreenDescriptor,
        encoder: &mut wgpu::CommandEncoder,
        callback_resources: &mut egui_wgpu::CallbackResources,
    ) -> Vec<wgpu::CommandBuffer> {
        let width = screen_descriptor.size_in_pixels[0].clamp(1, MAX_ENGINE_WIDTH);
        let height = screen_descriptor.size_in_pixels[1].clamp(1, MAX_ENGINE_HEIGHT);

        if callback_resources.get::<MangroveRenderEngine>().is_none() {
            let scene = (self.scene_builder)();
            callback_resources.insert(MangroveRenderEngine::new(
                device,
                queue,
                self.target_format,
                width,
                height,
                &scene,
            ));
        }

        if let Some(engine) = callback_resources.get_mut::<MangroveRenderEngine>() {
            engine.ensure_size(device, width, height);
            engine.encode_offscreen_passes(queue, encoder, &self.uniforms);
        }
        Vec::new()
    }

    fn paint(
        &self,
        _info: egui::PaintCallbackInfo,
        render_pass: &mut wgpu::RenderPass<'static>,
        callback_resources: &egui_wgpu::CallbackResources,
    ) {
        if let Some(engine) = callback_resources.get::<MangroveRenderEngine>() {
            engine.paint_composite(render_pass);
        }
    }
}

fn create_uploaded_buffer(
    device: &wgpu::Device,
    queue: &wgpu::Queue,
    label: &str,
    usage: wgpu::BufferUsages,
    data: &[u8],
) -> wgpu::Buffer {
    let buffer = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some(label),
        size: data.len().max(16) as u64,
        usage: usage | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    if !data.is_empty() {
        queue.write_buffer(&buffer, 0, data);
    }
    buffer
}

fn create_2d_view(
    device: &wgpu::Device,
    label: &str,
    width: u32,
    height: u32,
    format: wgpu::TextureFormat,
    usage: wgpu::TextureUsages,
) -> wgpu::TextureView {
    let tex = device.create_texture(&wgpu::TextureDescriptor {
        label: Some(label),
        size: wgpu::Extent3d {
            width: width.max(1),
            height: height.max(1),
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format,
        usage,
        view_formats: &[],
    });
    tex.create_view(&wgpu::TextureViewDescriptor::default())
}

#[allow(clippy::too_many_arguments)]
fn create_render_targets(
    device: &wgpu::Device,
    water_bgl: &wgpu::BindGroupLayout,
    post_bgl: &wgpu::BindGroupLayout,
    uniform_buffer: &wgpu::Buffer,
    shadow_view: &wgpu::TextureView,
    shadow_sampler: &wgpu::Sampler,
    linear_sampler: &wgpu::Sampler,
    hdr_format: wgpu::TextureFormat,
    depth_format: wgpu::TextureFormat,
    width: u32,
    height: u32,
) -> RenderTargets {
    let w = width.clamp(1, MAX_ENGINE_WIDTH);
    let h = height.clamp(1, MAX_ENGINE_HEIGHT);
    let half_w = (w / 2).max(1);
    let half_h = (h / 2).max(1);

    let main_hdr_view = create_2d_view(
        device,
        "engine.main.hdr",
        w,
        h,
        hdr_format,
        wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::TEXTURE_BINDING,
    );
    let main_depth_view = create_2d_view(
        device,
        "engine.main.depth",
        w,
        h,
        depth_format,
        wgpu::TextureUsages::RENDER_ATTACHMENT,
    );
    let refl_hdr_view = create_2d_view(
        device,
        "engine.refl.hdr",
        half_w,
        half_h,
        hdr_format,
        wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::TEXTURE_BINDING,
    );
    let refl_depth_view = create_2d_view(
        device,
        "engine.refl.depth",
        half_w,
        half_h,
        depth_format,
        wgpu::TextureUsages::RENDER_ATTACHMENT,
    );
    let bloom_ping_view = create_2d_view(
        device,
        "engine.bloom.ping",
        half_w,
        half_h,
        hdr_format,
        wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::TEXTURE_BINDING,
    );
    let bloom_pong_view = create_2d_view(
        device,
        "engine.bloom.pong",
        half_w,
        half_h,
        hdr_format,
        wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::TEXTURE_BINDING,
    );

    let water_bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("engine.water.bg"),
        layout: water_bgl,
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: uniform_buffer.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: wgpu::BindingResource::TextureView(shadow_view),
            },
            wgpu::BindGroupEntry {
                binding: 2,
                resource: wgpu::BindingResource::Sampler(shadow_sampler),
            },
            wgpu::BindGroupEntry {
                binding: 3,
                resource: wgpu::BindingResource::TextureView(&refl_hdr_view),
            },
            wgpu::BindGroupEntry {
                binding: 4,
                resource: wgpu::BindingResource::Sampler(linear_sampler),
            },
        ],
    });

    let bloom_h_bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("engine.bloom.h.bg"),
        layout: post_bgl,
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: uniform_buffer.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: wgpu::BindingResource::TextureView(&main_hdr_view),
            },
            wgpu::BindGroupEntry {
                binding: 2,
                resource: wgpu::BindingResource::TextureView(&refl_hdr_view),
            },
            wgpu::BindGroupEntry {
                binding: 3,
                resource: wgpu::BindingResource::Sampler(linear_sampler),
            },
        ],
    });

    let bloom_v_bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("engine.bloom.v.bg"),
        layout: post_bgl,
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: uniform_buffer.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: wgpu::BindingResource::TextureView(&bloom_ping_view),
            },
            wgpu::BindGroupEntry {
                binding: 2,
                resource: wgpu::BindingResource::TextureView(&refl_hdr_view),
            },
            wgpu::BindGroupEntry {
                binding: 3,
                resource: wgpu::BindingResource::Sampler(linear_sampler),
            },
        ],
    });

    let composite_bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("engine.composite.bg"),
        layout: post_bgl,
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: uniform_buffer.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: wgpu::BindingResource::TextureView(&main_hdr_view),
            },
            wgpu::BindGroupEntry {
                binding: 2,
                resource: wgpu::BindingResource::TextureView(&bloom_pong_view),
            },
            wgpu::BindGroupEntry {
                binding: 3,
                resource: wgpu::BindingResource::Sampler(linear_sampler),
            },
        ],
    });

    RenderTargets {
        width: w,
        height: h,
        main_hdr_view,
        main_depth_view,
        refl_hdr_view,
        refl_depth_view,
        bloom_ping_view,
        bloom_pong_view,
        water_bg,
        bloom_h_bg,
        bloom_v_bg,
        composite_bg,
    }
}

fn tri_list_primitive() -> wgpu::PrimitiveState {
    wgpu::PrimitiveState {
        topology: wgpu::PrimitiveTopology::TriangleList,
        strip_index_format: None,
        front_face: wgpu::FrontFace::Ccw,
        cull_mode: None,
        unclipped_depth: false,
        polygon_mode: wgpu::PolygonMode::Fill,
        conservative: false,
    }
}

fn opaque_target(format: wgpu::TextureFormat) -> wgpu::ColorTargetState {
    wgpu::ColorTargetState {
        format,
        blend: None,
        write_mask: wgpu::ColorWrites::ALL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pod_structs_match_wgsl_layouts() {
        assert_eq!(size_of::<EngineVertex>(), 48);
        assert_eq!(size_of::<WaterVertex>(), 20);
        assert_eq!(size_of::<FoliageInstance>(), 48);
        assert_eq!(size_of::<SceneUniforms>(), 352);
        assert_eq!(size_of::<SceneUniforms>() % 16, 0);
    }

    #[test]
    fn uniform_mirror_flips_camera_across_water_plane_and_enables_clip() {
        let u = SceneUniforms::build_frame(
            Vec3::new(-1.5, 2.6, 10.0),
            Vec3::new(3.0, 2.1, -13.0),
            16.0 / 9.0,
            2.5,
            0.5,
            0.0,
            1.0,
            [[0.0; 4]; 4],
        );
        let r = u.mirrored_for_water_plane();
        assert_eq!(r.view_proj, u.refl_view_proj);
        assert_eq!(r.cam_pos_time[1], -u.cam_pos_time[1]);
        assert!((r.cam_forward[1] + u.cam_forward[1]).abs() < 1e-5);
        assert!((r.cam_right[0] + u.cam_right[0]).abs() < 1e-5);
        assert!((r.cam_right[2] + u.cam_right[2]).abs() < 1e-5);
        assert!((r.cam_up[1] + u.cam_up[1]).abs() < 1e-5);
        assert_eq!(r.params[2], 1.0);
        assert_eq!(u.params[2], 0.0);

        let vp = Mat4::from_cols_array_2d(&u.view_proj);
        let target_ndc = vp.project_point3(Vec3::new(3.0, 2.1, -13.0));
        assert!(target_ndc.x.abs() < 1e-4);
        assert!(target_ndc.y.abs() < 1e-4);
        assert!(target_ndc.z > 0.0 && target_ndc.z < 1.0);

        let lvp = Mat4::from_cols_array_2d(&u.light_view_proj);
        let shadow_ndc = lvp.project_point3(Vec3::new(1.5, 1.5, -11.5));
        assert!(shadow_ndc.x.abs() < 1e-4);
        assert!(shadow_ndc.y.abs() < 1e-4);
        assert!(shadow_ndc.z > 0.0 && shadow_ndc.z < 1.0);
    }
}
