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

        (Language::En, TextKey::DeliverySaved) => "Saved in Vault",
        (Language::Es, TextKey::DeliverySaved) => "Guardado en la bóveda",
        (Language::Zh, TextKey::DeliverySaved) => "已保存至保险库",

        (Language::En, TextKey::DeliveryWaiting) => "Waiting for Peer",
        (Language::Es, TextKey::DeliveryWaiting) => "Esperando al par",
        (Language::Zh, TextKey::DeliveryWaiting) => "等待对方上线",

        (Language::En, TextKey::DeliveryDelivered) => "Delivered",
        (Language::Es, TextKey::DeliveryDelivered) => "Entregado",
        (Language::Zh, TextKey::DeliveryDelivered) => "已送达",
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
        ];

        for lang in Language::ALL {
            for key in keys {
                assert!(!lang.text(key).is_empty());
            }
        }
    }
}
