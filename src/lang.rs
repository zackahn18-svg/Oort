#![allow(dead_code)]

use serde::{Deserialize, Serialize};

/// Supported release languages (fully offline).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    En,
    Es,
    Zh,
}

impl Language {
    pub const ALL: [Self; 3] = [Self::En, Self::Es, Self::Zh];

    /// ISO 639-1 lowercase language code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Es => "es",
            Self::Zh => "zh",
        }
    }

    /// Native display name for language selectors.
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::Es => "Español",
            Self::Zh => "中文",
        }
    }

    /// Parses a language code or locale tag (e.g., `"en"`, `"es-MX"`, `"zh_CN"`).
    pub fn from_code(input: &str) -> Option<Self> {
        let primary = input.trim().split(['-', '_']).next()?;
        if primary.eq_ignore_ascii_case("en") {
            Some(Self::En)
        } else if primary.eq_ignore_ascii_case("es") {
            Some(Self::Es)
        } else if primary.eq_ignore_ascii_case("zh") {
            Some(Self::Zh)
        } else {
            None
        }
    }

    /// Looks up a localized string for this language.
    pub const fn text(self, key: TextKey) -> &'static str {
        text(self, key)
    }
}

/// Stable keys for offline UI copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextKey {
    AppName,
    Tagline,
    WindowTitle,
    DeliverySaved,
    DeliveryWaiting,
    DeliveryDelivered,
    NavChat,
    NavPantheon,
    NavSettings,
    ContactsHeading,
    VerifiedBadge,
    MessagePlaceholder,
    SendButton,
    SettingsHeading,
    LanguageLabel,
    AnimationIntensityLabel,
    AnimationFrozenHint,
    FailClosedLabel,
    FailClosedActive,
    PantheonHeading,
    PantheonSubtitle,
    Pillar1Title,
    Pillar1Body,
    Pillar2Title,
    Pillar2Body,
    Pillar3Title,
    Pillar3Body,
    Pillar4Title,
    Pillar4Body,
    IntroSkipHint,
    TamperModalTitle,
    TamperModalBody,
    TamperModalBodyUnconfirmed,
    TamperKeepLockedButton,
    TamperArmWipeCheck,
    TamperConfirmWipeButton,
    TamperLockedBanner,
    TamperLockedBannerUnconfirmed,
    TamperWipedBanner,
    VerificationCodeLabel,
    SafetyNumberLabel,
    VaultCreateTitle,
    VaultUnlockTitle,
    PassphraseLabel,
    ConfirmPassphraseLabel,
    EnableTotpLabel,
    TotpCodeLabel,
    CreateVaultButton,
    UnlockVaultButton,
    LockVaultButton,
    TotpBackupTitle,
    TotpBackupBody,
    TotpBackupConfirmButton,
    AddPeerButton,
    AddPeerHeading,
    InviteUriPlaceholder,
    NicknamePlaceholder,
    AddPeerConfirmButton,
    MyInviteButton,
    MyInviteHeading,
    LocalDestinationPlaceholder,
    GenerateInviteButton,
    UnverifiedBadge,
    MarkVerifiedButton,
    MarkUnverifiedButton,
    EmptyPeersHint,
    EmptyChatHint,
    TunnelReadyPrefix,
    TunnelWaitingStatus,
}

/// Returns the static localized string for `lang` and `key`.
pub const fn text(lang: Language, key: TextKey) -> &'static str {
    match (lang, key) {
        (_, TextKey::AppName) => "Oort",

        (Language::En, TextKey::Tagline) => "Privacy is natural.",
        (Language::Es, TextKey::Tagline) => "La privacidad es natural.",
        (Language::Zh, TextKey::Tagline) => "隐私是自然的。",

        (Language::En, TextKey::WindowTitle) => "Oort — Privacy is natural.",
        (Language::Es, TextKey::WindowTitle) => "Oort — La privacidad es natural.",
        (Language::Zh, TextKey::WindowTitle) => "Oort — 隐私是自然的。",

        (Language::En, TextKey::DeliverySaved) => "Saved here",
        (Language::Es, TextKey::DeliverySaved) => "Guardado en la bóveda",
        (Language::Zh, TextKey::DeliverySaved) => "已保存至保险库",

        (Language::En, TextKey::DeliveryWaiting) => "Waiting for your friend",
        (Language::Es, TextKey::DeliveryWaiting) => "Esperando al par",
        (Language::Zh, TextKey::DeliveryWaiting) => "等待对方上线",

        (Language::En, TextKey::DeliveryDelivered) => "Delivered",
        (Language::Es, TextKey::DeliveryDelivered) => "Entregado",
        (Language::Zh, TextKey::DeliveryDelivered) => "已送达",

        (Language::En, TextKey::NavChat) => "Chats",
        (Language::Es, TextKey::NavChat) => "Chats",
        (Language::Zh, TextKey::NavChat) => "对话",

        (Language::En, TextKey::NavPantheon) => "Our values",
        (Language::Es, TextKey::NavPantheon) => "Panteón",
        (Language::Zh, TextKey::NavPantheon) => "四柱殿",

        (Language::En, TextKey::NavSettings) => "Settings",
        (Language::Es, TextKey::NavSettings) => "Ajustes",
        (Language::Zh, TextKey::NavSettings) => "设置",

        (Language::En, TextKey::ContactsHeading) => "Friends",
        (Language::Es, TextKey::ContactsHeading) => "Pares",
        (Language::Zh, TextKey::ContactsHeading) => "联系人",

        (Language::En, TextKey::VerifiedBadge) => "Verified",
        (Language::Es, TextKey::VerifiedBadge) => "Verificado",
        (Language::Zh, TextKey::VerifiedBadge) => "已验证",

        (Language::En, TextKey::MessagePlaceholder) => "Say something…",
        (Language::Es, TextKey::MessagePlaceholder) => "Escribe un mensaje privado...",
        (Language::Zh, TextKey::MessagePlaceholder) => "输入私密消息...",

        (Language::En, TextKey::SendButton) => "Send",
        (Language::Es, TextKey::SendButton) => "Enviar",
        (Language::Zh, TextKey::SendButton) => "发送",

        (Language::En, TextKey::SettingsHeading) => "Settings",
        (Language::Es, TextKey::SettingsHeading) => "Ajustes",
        (Language::Zh, TextKey::SettingsHeading) => "设置",

        (Language::En, TextKey::LanguageLabel) => "Language",
        (Language::Es, TextKey::LanguageLabel) => "Idioma",
        (Language::Zh, TextKey::LanguageLabel) => "语言",

        (Language::En, TextKey::AnimationIntensityLabel) => "Animation Intensity",
        (Language::Es, TextKey::AnimationIntensityLabel) => "Intensidad de animación",
        (Language::Zh, TextKey::AnimationIntensityLabel) => "动画强度",

        (Language::En, TextKey::AnimationFrozenHint) => {
            "0% freezes all motion for zero idle GPU drain."
        }
        (Language::Es, TextKey::AnimationFrozenHint) => {
            "0% congela todo movimiento sin consumo de GPU en reposo."
        }
        (Language::Zh, TextKey::AnimationFrozenHint) => "0% 冻结所有动效，空闲时零 GPU 消耗。",

        (Language::En, TextKey::FailClosedLabel) => "Fail-Closed Kill Switch",
        (Language::Es, TextKey::FailClosedLabel) => "Bloqueo estricto de red",
        (Language::Zh, TextKey::FailClosedLabel) => "故障关闭开关",

        (Language::En, TextKey::FailClosedActive) => "Enabled (no clearnet fallback)",
        (Language::Es, TextKey::FailClosedActive) => "Activo (sin salida a red abierta)",
        (Language::Zh, TextKey::FailClosedActive) => "已启用（禁止回退到明网）",

        (Language::En, TextKey::PantheonHeading) => "The Four-Column Pantheon",
        (Language::Es, TextKey::PantheonHeading) => "El Panteón de Cuatro Columnas",
        (Language::Zh, TextKey::PantheonHeading) => "四柱架构原则",

        (Language::En, TextKey::PantheonSubtitle) => {
            "Every feature in Oort upholds all four pillars equally."
        }
        (Language::Es, TextKey::PantheonSubtitle) => {
            "Cada función en Oort sostiene los cuatro pilares por igual."
        }
        (Language::Zh, TextKey::PantheonSubtitle) => "Oort 的每项功能都同等坚守以下四根支柱。",

        (Language::En, TextKey::Pillar1Title) => "Nothing personal leaves your computer",
        (Language::Es, TextKey::Pillar1Title) => "Nada personal sale de tu equipo",
        (Language::Zh, TextKey::Pillar1Title) => "个人数据永不离开本机",

        (Language::En, TextKey::Pillar1Body) => {
            "Zero central servers, zero cloud databases, zero registration, and zero telemetry."
        }
        (Language::Es, TextKey::Pillar1Body) => {
            "Cero servidores centrales, cero nube, cero registro y cero telemetría."
        }
        (Language::Zh, TextKey::Pillar1Body) => "无中心服务器、无云端数据库、无账号注册、无遥测。",

        (Language::En, TextKey::Pillar2Title) => "Your hardware is your hardware",
        (Language::Es, TextKey::Pillar2Title) => "Tu hardware es tu hardware",
        (Language::Zh, TextKey::Pillar2Title) => "你的硬件只属于你",

        (Language::En, TextKey::Pillar2Body) => {
            "Never auto-wipes files, never installs hidden daemons, and stays fully configurable."
        }
        (Language::Es, TextKey::Pillar2Body) => {
            "Nunca borra archivos sin permiso, sin servicios ocultos y totalmente configurable."
        }
        (Language::Zh, TextKey::Pillar2Body) => "绝不自动清除文件，无隐藏后台服务，完全可定制。",

        (Language::En, TextKey::Pillar3Title) => "Independent, non-state tools",
        (Language::Es, TextKey::Pillar3Title) => "Herramientas independientes",
        (Language::Zh, TextKey::Pillar3Title) => "独立、非国家主导的工具",

        (Language::En, TextKey::Pillar3Body) => {
            "Built strictly on BLAKE3, Argon2id, ChaCha20-Poly1305, Ristretto255, X25519, and I2P."
        }
        (Language::Es, TextKey::Pillar3Body) => {
            "Construido sobre BLAKE3, Argon2id, ChaCha20-Poly1305, Ristretto255, X25519 e I2P."
        }
        (Language::Zh, TextKey::Pillar3Body) => {
            "严格采用 BLAKE3、Argon2id、ChaCha20-Poly1305、Ristretto255、X25519 与 I2P。"
        }

        (Language::En, TextKey::Pillar4Title) => "Pure software, zero noise",
        (Language::Es, TextKey::Pillar4Title) => "Software puro, cero ruido",
        (Language::Zh, TextKey::Pillar4Title) => "纯粹软件，零噪音",

        (Language::En, TextKey::Pillar4Body) => {
            "Zero ads, zero paid tiers, zero corporate branding, and zero watermarks."
        }
        (Language::Es, TextKey::Pillar4Body) => {
            "Cero anuncios, cero planes de pago, cero marcas corporativas y cero ruido."
        }
        (Language::Zh, TextKey::Pillar4Body) => "无广告、无付费等级、无商业植入、无多余水印。",

        (Language::En, TextKey::IntroSkipHint) => "Click or press Esc to skip",
        (Language::Es, TextKey::IntroSkipHint) => "Haz clic o pulsa Esc para omitir",
        (Language::Zh, TextKey::IntroSkipHint) => "点击或按 Esc 跳过",

        (Language::En, TextKey::TamperModalTitle) => "Integrity Alert — Vault Locked",
        (Language::Es, TextKey::TamperModalTitle) => "Alerta de integridad — Bóveda bloqueada",
        (Language::Zh, TextKey::TamperModalTitle) => "完整性警报 — 保险库已锁定",

        (Language::En, TextKey::TamperModalBody) => {
            "The vault worker was stopped, keys were wiped from RAM, and all network routes are frozen. Oort never deletes your files without your permission."
        }
        (Language::Es, TextKey::TamperModalBody) => {
            "El proceso de la bóveda se detuvo, las claves en RAM se borraron y las rutas de red están congeladas. Oort nunca borra tus archivos sin tu permiso."
        }
        (Language::Zh, TextKey::TamperModalBody) => {
            "保险库进程已停止，内存密钥已清零且网络通道已冻结。未经您的明确许可，Oort 绝不会删除任何本地文件。"
        }

        (Language::En, TextKey::TamperModalBodyUnconfirmed) => {
            "Warning: Bus 1 did not confirm stopping the vault or wiping RAM keys. Network routes are frozen—close Oort immediately. Oort never deletes your files without your permission."
        }
        (Language::Es, TextKey::TamperModalBodyUnconfirmed) => {
            "Advertencia: el bus 1 no confirmó detener la bóveda ni borrar las claves en RAM. La red está congelada; cierra Oort de inmediato. Oort nunca borra tus archivos sin tu permiso."
        }
        (Language::Zh, TextKey::TamperModalBodyUnconfirmed) => {
            "警告：Bus 1 未确认已停止保险库或清零内存密钥。网络通道已冻结，请立即关闭 Oort。未经许可，Oort 绝不会删除任何文件。"
        }

        (Language::En, TextKey::TamperKeepLockedButton) => "Keep Encrypted Files (Stay Locked)",
        (Language::Es, TextKey::TamperKeepLockedButton) => {
            "Conservar archivos cifrados (mantener bloqueo)"
        }
        (Language::Zh, TextKey::TamperKeepLockedButton) => "保留加密文件（保持锁定）",

        (Language::En, TextKey::TamperArmWipeCheck) => {
            "I am the hardware owner and want to permanently overwrite local Oort data."
        }
        (Language::Es, TextKey::TamperArmWipeCheck) => {
            "Soy el propietario del equipo y deseo sobrescribir permanentemente los datos locales."
        }
        (Language::Zh, TextKey::TamperArmWipeCheck) => {
            "确认我是本机所有者，并希望永久覆写及删除本地 Oort 数据。"
        }

        (Language::En, TextKey::TamperConfirmWipeButton) => "Confirm Emergency Wipe",
        (Language::Es, TextKey::TamperConfirmWipeButton) => "Confirmar borrado de emergencia",
        (Language::Zh, TextKey::TamperConfirmWipeButton) => "确认紧急擦除",

        (Language::En, TextKey::TamperLockedBanner) => {
            "Vault stopped, keys zeroed in RAM & transport frozen — local encrypted files preserved."
        }
        (Language::Es, TextKey::TamperLockedBanner) => {
            "Bóveda detenida, claves en RAM borradas y red congelada — archivos locales conservados."
        }
        (Language::Zh, TextKey::TamperLockedBanner) => {
            "保险库已停止，内存密钥已清零，网络已冻结 — 本地加密文件完好保留。"
        }

        (Language::En, TextKey::TamperLockedBannerUnconfirmed) => {
            "Transport frozen — RAM key wipe was NOT confirmed; close Oort immediately. Files preserved."
        }
        (Language::Es, TextKey::TamperLockedBannerUnconfirmed) => {
            "Red congelada — NO se confirmó el borrado de claves en RAM; cierra Oort de inmediato. Archivos conservados."
        }
        (Language::Zh, TextKey::TamperLockedBannerUnconfirmed) => {
            "网络已冻结 — 未确认内存密钥已清零；请立即关闭 Oort。本地文件已保留。"
        }

        (Language::En, TextKey::TamperWipedBanner) => {
            "Owner-confirmed emergency wipe completed — transport frozen."
        }
        (Language::Es, TextKey::TamperWipedBanner) => {
            "Borrado de emergencia confirmado completado — red congelada."
        }
        (Language::Zh, TextKey::TamperWipedBanner) => "已完成所有者确认的紧急擦除 — 网络已冻结。",

        (Language::En, TextKey::VerificationCodeLabel) => "Verification Emoji Code (96-bit)",
        (Language::Es, TextKey::VerificationCodeLabel) => "Código de verificación (96 bits)",
        (Language::Zh, TextKey::VerificationCodeLabel) => "表情校验码（96 位）",

        (Language::En, TextKey::SafetyNumberLabel) => "Safety Number (60 digits)",
        (Language::Es, TextKey::SafetyNumberLabel) => "Número de seguridad (60 dígitos)",
        (Language::Zh, TextKey::SafetyNumberLabel) => "安全号码（60 位数字）",

        (Language::En, TextKey::VaultCreateTitle) => "Make yourself at home",
        (Language::Es, TextKey::VaultCreateTitle) => "Crear bóveda local",
        (Language::Zh, TextKey::VaultCreateTitle) => "创建本地保险库",

        (Language::En, TextKey::VaultUnlockTitle) => "Welcome back",
        (Language::Es, TextKey::VaultUnlockTitle) => "Desbloquear bóveda local",
        (Language::Zh, TextKey::VaultUnlockTitle) => "解锁本地保险库",

        (Language::En, TextKey::PassphraseLabel) => "Passphrase",
        (Language::Es, TextKey::PassphraseLabel) => "Frase de contraseña",
        (Language::Zh, TextKey::PassphraseLabel) => "口令",

        (Language::En, TextKey::ConfirmPassphraseLabel) => "Type it once more",
        (Language::Es, TextKey::ConfirmPassphraseLabel) => "Confirmar frase de contraseña",
        (Language::Zh, TextKey::ConfirmPassphraseLabel) => "确认口令",

        (Language::En, TextKey::EnableTotpLabel) => "Add a six-digit code for extra protection",
        (Language::Es, TextKey::EnableTotpLabel) => "Requerir código de 6 dígitos",
        (Language::Zh, TextKey::EnableTotpLabel) => "启用 6 位动态验证码",

        (Language::En, TextKey::TotpCodeLabel) => "Two-step code, if you use one",
        (Language::Es, TextKey::TotpCodeLabel) => "Código de 6 dígitos (si está activo)",
        (Language::Zh, TextKey::TotpCodeLabel) => "6 位验证码（如已启用）",

        (Language::En, TextKey::CreateVaultButton) => "Let’s get started",
        (Language::Es, TextKey::CreateVaultButton) => "Crear bóveda",
        (Language::Zh, TextKey::CreateVaultButton) => "创建保险库",

        (Language::En, TextKey::UnlockVaultButton) => "Open my chats",
        (Language::Es, TextKey::UnlockVaultButton) => "Desbloquear",
        (Language::Zh, TextKey::UnlockVaultButton) => "解锁",

        (Language::En, TextKey::LockVaultButton) => "Lock Oort",
        (Language::Es, TextKey::LockVaultButton) => "Bloquear bóveda",
        (Language::Zh, TextKey::LockVaultButton) => "锁定保险库",

        (Language::En, TextKey::TotpBackupTitle) => "Save Your Two-Step Secret",
        (Language::Es, TextKey::TotpBackupTitle) => "Guarda tu secreto de dos pasos",
        (Language::Zh, TextKey::TotpBackupTitle) => "请保存两步验证密钥",

        (Language::En, TextKey::TotpBackupBody) => {
            "Write this secret down offline right now. It is shown only once and is required to unlock your vault."
        }
        (Language::Es, TextKey::TotpBackupBody) => {
            "Anota este secreto sin conexión ahora mismo. Solo se muestra una vez y es necesario para desbloquear tu bóveda."
        }
        (Language::Zh, TextKey::TotpBackupBody) => {
            "请立即离线记录此密钥。该密钥仅显示一次，解锁保险库时必须使用。"
        }

        (Language::En, TextKey::TotpBackupConfirmButton) => "I saved this secret offline",
        (Language::Es, TextKey::TotpBackupConfirmButton) => "Guardé este secreto sin conexión",
        (Language::Zh, TextKey::TotpBackupConfirmButton) => "我已离线保存此密钥",

        (Language::En, TextKey::AddPeerButton) => "+ Add friend",
        (Language::Es, TextKey::AddPeerButton) => "Añadir par",
        (Language::Zh, TextKey::AddPeerButton) => "添加联系人",

        (Language::En, TextKey::AddPeerHeading) => "Paste a friend’s invitation",
        (Language::Es, TextKey::AddPeerHeading) => "Añadir par desde invitación",
        (Language::Zh, TextKey::AddPeerHeading) => "通过邀请链接添加联系人",

        (Language::En, TextKey::InviteUriPlaceholder) => "oort://invite/v1/...",
        (Language::Es, TextKey::InviteUriPlaceholder) => "oort://invite/v1/...",
        (Language::Zh, TextKey::InviteUriPlaceholder) => "oort://invite/v1/...",

        (Language::En, TextKey::NicknamePlaceholder) => "Nickname (optional)",
        (Language::Es, TextKey::NicknamePlaceholder) => "Apodo (opcional)",
        (Language::Zh, TextKey::NicknamePlaceholder) => "昵称（可选）",

        (Language::En, TextKey::AddPeerConfirmButton) => "Add friend",
        (Language::Es, TextKey::AddPeerConfirmButton) => "Guardar par",
        (Language::Zh, TextKey::AddPeerConfirmButton) => "保存联系人",

        (Language::En, TextKey::MyInviteButton) => "Invite a friend",
        (Language::Es, TextKey::MyInviteButton) => "Mi invitación",
        (Language::Zh, TextKey::MyInviteButton) => "我的邀请",

        (Language::En, TextKey::MyInviteHeading) => "Your invitation • Share only with friends",
        (Language::Es, TextKey::MyInviteHeading) => "Crear invitación firmada",
        (Language::Zh, TextKey::MyInviteHeading) => "生成签名邀请链接",

        (Language::En, TextKey::LocalDestinationPlaceholder) => "youraddress.b32.i2p",
        (Language::Es, TextKey::LocalDestinationPlaceholder) => "tudireccion.b32.i2p",
        (Language::Zh, TextKey::LocalDestinationPlaceholder) => "youraddress.b32.i2p",

        (Language::En, TextKey::GenerateInviteButton) => "Create link",
        (Language::Es, TextKey::GenerateInviteButton) => "Generar invitación",
        (Language::Zh, TextKey::GenerateInviteButton) => "生成邀请",

        (Language::En, TextKey::UnverifiedBadge) => "Unverified",
        (Language::Es, TextKey::UnverifiedBadge) => "Sin verificar",
        (Language::Zh, TextKey::UnverifiedBadge) => "未验证",

        (Language::En, TextKey::MarkVerifiedButton) => "Mark Verified",
        (Language::Es, TextKey::MarkVerifiedButton) => "Marcar verificado",
        (Language::Zh, TextKey::MarkVerifiedButton) => "标记为已验证",

        (Language::En, TextKey::MarkUnverifiedButton) => "Remove Verification",
        (Language::Es, TextKey::MarkUnverifiedButton) => "Quitar verificación",
        (Language::Zh, TextKey::MarkUnverifiedButton) => "取消验证",

        (Language::En, TextKey::EmptyPeersHint) => {
            "Your friends will appear here."
        }
        (Language::Es, TextKey::EmptyPeersHint) => {
            "Aún no hay pares. Usa Añadir par para pegar una invitación."
        }
        (Language::Zh, TextKey::EmptyPeersHint) => "暂无联系人。点击“添加联系人”粘贴邀请链接。",

        (Language::En, TextKey::EmptyChatHint) => {
            "Share your link or paste a friend’s to start chatting."
        }
        (Language::Es, TextKey::EmptyChatHint) => {
            "Selecciona o añade un par para iniciar un chat privado."
        }
        (Language::Zh, TextKey::EmptyChatHint) => "选择或添加联系人以开始私密对话。",

        (Language::En, TextKey::TunnelReadyPrefix) => "My address",
        (Language::Es, TextKey::TunnelReadyPrefix) => "Mi dirección",
        (Language::Zh, TextKey::TunnelReadyPrefix) => "我的地址",

        (Language::En, TextKey::TunnelWaitingStatus) => "Connecting… Is i2pd running?",
        (Language::Es, TextKey::TunnelWaitingStatus) => "Esperando a i2pd local...",
        (Language::Zh, TextKey::TunnelWaitingStatus) => "等待本地 i2pd...",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_language_codes() {
        assert_eq!(Language::from_code("en"), Some(Language::En));
        assert_eq!(Language::from_code("ES-mx"), Some(Language::Es));
        assert_eq!(Language::from_code("zh_CN"), Some(Language::Zh));
        assert_eq!(Language::from_code("fr"), None);
    }

    #[test]
    fn all_keys_have_non_empty_translations() {
        let keys = [
            TextKey::AppName,
            TextKey::Tagline,
            TextKey::WindowTitle,
            TextKey::DeliverySaved,
            TextKey::DeliveryWaiting,
            TextKey::DeliveryDelivered,
            TextKey::NavChat,
            TextKey::NavPantheon,
            TextKey::NavSettings,
            TextKey::ContactsHeading,
            TextKey::VerifiedBadge,
            TextKey::MessagePlaceholder,
            TextKey::SendButton,
            TextKey::SettingsHeading,
            TextKey::LanguageLabel,
            TextKey::AnimationIntensityLabel,
            TextKey::AnimationFrozenHint,
            TextKey::FailClosedLabel,
            TextKey::FailClosedActive,
            TextKey::PantheonHeading,
            TextKey::PantheonSubtitle,
            TextKey::Pillar1Title,
            TextKey::Pillar1Body,
            TextKey::Pillar2Title,
            TextKey::Pillar2Body,
            TextKey::Pillar3Title,
            TextKey::Pillar3Body,
            TextKey::Pillar4Title,
            TextKey::Pillar4Body,
            TextKey::IntroSkipHint,
            TextKey::TamperModalTitle,
            TextKey::TamperModalBody,
            TextKey::TamperModalBodyUnconfirmed,
            TextKey::TamperKeepLockedButton,
            TextKey::TamperArmWipeCheck,
            TextKey::TamperConfirmWipeButton,
            TextKey::TamperLockedBanner,
            TextKey::TamperLockedBannerUnconfirmed,
            TextKey::TamperWipedBanner,
            TextKey::VerificationCodeLabel,
            TextKey::SafetyNumberLabel,
            TextKey::VaultCreateTitle,
            TextKey::VaultUnlockTitle,
            TextKey::PassphraseLabel,
            TextKey::ConfirmPassphraseLabel,
            TextKey::EnableTotpLabel,
            TextKey::TotpCodeLabel,
            TextKey::CreateVaultButton,
            TextKey::UnlockVaultButton,
            TextKey::LockVaultButton,
            TextKey::TotpBackupTitle,
            TextKey::TotpBackupBody,
            TextKey::TotpBackupConfirmButton,
            TextKey::AddPeerButton,
            TextKey::AddPeerHeading,
            TextKey::InviteUriPlaceholder,
            TextKey::NicknamePlaceholder,
            TextKey::AddPeerConfirmButton,
            TextKey::MyInviteButton,
            TextKey::MyInviteHeading,
            TextKey::LocalDestinationPlaceholder,
            TextKey::GenerateInviteButton,
            TextKey::UnverifiedBadge,
            TextKey::MarkVerifiedButton,
            TextKey::MarkUnverifiedButton,
            TextKey::EmptyPeersHint,
            TextKey::EmptyChatHint,
            TextKey::TunnelReadyPrefix,
            TextKey::TunnelWaitingStatus,
        ];

        for lang in Language::ALL {
            for key in keys {
                assert!(!lang.text(key).is_empty());
            }
        }
    }
}
