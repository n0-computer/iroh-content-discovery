//! Names under a Pkarr key: its apex, and the apps it publishes besides it.

use std::{fmt, str::FromStr};

use iroh_base::PublicKey;
use n0_error::e;

use crate::pkarr_name;

/// Length of a public key in z-base-32.
const ENCODED_KEY_LEN: usize = 52;

/// Longest [`AppName`], in bytes.
///
/// A DNS label holds 63 bytes: the app name, a `-`, and the key in z-base-32.
pub const MAX_APP_NAME_LEN: usize = 63 - 1 - ENCODED_KEY_LEN;

/// The apex of a Pkarr key, or one of its apps.
///
/// It displays and parses as its label, `<z32>` or `<app>-<z32>`.
///
/// # Examples
///
/// ```
/// use iroh_mainline_endpoint_discovery::PkarrName;
///
/// let key = "yj4cnq6xi8ypq5jrdpb6dwzyqqbsh5cm4gpgnjbp7bt6z6fo8m6y";
/// let name: PkarrName = format!("chat-{key}").parse().unwrap();
/// assert_eq!(name.app.unwrap().as_str(), "chat");
/// assert_eq!(name.record_name(), format!("chat.{key}"));
/// assert_eq!(name.to_string(), format!("chat-{key}"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PkarrName {
    /// The key whose signed packet has the record.
    pub key: PublicKey,
    /// The app, or `None` for the apex.
    pub app: Option<AppName>,
}

impl PkarrName {
    /// Returns the name of its `HTTPS` record in the key's packet, `<z32>` or `<app>.<z32>`.
    pub fn record_name(&self) -> String {
        record_name(self.key.as_bytes(), self.app.as_ref())
    }
}

impl fmt::Display for PkarrName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(app) = self.app {
            write!(f, "{app}-")?;
        }
        f.write_str(&pkarr_name(self.key.as_bytes()))
    }
}

impl FromStr for PkarrName {
    type Err = InvalidPkarrName;

    /// Parses a label, `<z32>` or `<app>-<z32>`.
    fn from_str(label: &str) -> Result<Self, Self::Err> {
        // z-base-32 has no `-`, so the key is the end of the label.
        let (app, key) = label
            .len()
            .checked_sub(ENCODED_KEY_LEN)
            .and_then(|split| label.split_at_checked(split))
            .ok_or(e!(InvalidPkarrName))?;
        let app = match app {
            "" => None,
            app => app
                .strip_suffix('-')
                .and_then(|app| app.parse::<AppName>().ok())
                .map(Some)
                .ok_or(e!(InvalidPkarrName))?,
        };
        let bytes = z32::decode(key.as_bytes())
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .filter(|bytes| pkarr_name(bytes) == key)
            .ok_or(e!(InvalidPkarrName))?;
        let key = PublicKey::from_bytes(&bytes).map_err(|_| e!(InvalidPkarrName))?;
        Ok(Self { key, app })
    }
}

/// Rejection of a string that is not a [`PkarrName`].
#[n0_error::stack_error(derive, add_meta)]
#[error("expected a Pkarr key in canonical z-base-32, or <app>-<key>")]
pub struct InvalidPkarrName {}

/// The name of an app a Pkarr key publishes besides its apex.
///
/// An app name is 1 to [`MAX_APP_NAME_LEN`] lowercase letters and digits, in
/// groups joined by single hyphens, such as `chat` or `my-app`. Its link puts
/// the app before the key in one DNS label, `https://<app>-<key>.pkarr.net/`.
/// In the key's signed packet, the app's `HTTPS` record is named
/// `<app>.<key>`.
///
/// # Examples
///
/// ```
/// use iroh_mainline_endpoint_discovery::AppName;
///
/// let app: AppName = "my-app".parse().unwrap();
/// assert_eq!(app.as_str(), "my-app");
/// assert!("My-App".parse::<AppName>().is_err());
/// assert!("a--b".parse::<AppName>().is_err());
/// assert!("much-too-long".parse::<AppName>().is_err());
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AppName {
    len: u8,
    bytes: [u8; MAX_APP_NAME_LEN],
}

impl AppName {
    /// Returns the name as a string.
    pub fn as_str(&self) -> &str {
        self.bytes
            .get(..usize::from(self.len))
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or_default()
    }
}

impl FromStr for AppName {
    type Err = InvalidAppName;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        // IDNA reserves labels with `--`, such as `xn--...`, so an app name has none.
        let is_valid = (1..=MAX_APP_NAME_LEN).contains(&value.len())
            && value.split('-').all(|group| {
                !group.is_empty()
                    && group
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            });
        let len = u8::try_from(value.len())
            .ok()
            .filter(|_| is_valid)
            .ok_or(e!(InvalidAppName))?;
        let mut bytes = [0; MAX_APP_NAME_LEN];
        for (slot, byte) in bytes.iter_mut().zip(value.bytes()) {
            *slot = byte;
        }
        Ok(Self { len, bytes })
    }
}

impl fmt::Display for AppName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for AppName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AppName({:?})", self.as_str())
    }
}

/// Rejection of a string that is not an [`AppName`].
#[n0_error::stack_error(derive, add_meta)]
#[error(
    "an app name is 1 to {} lowercase letters and digits, in groups joined by single hyphens",
    MAX_APP_NAME_LEN
)]
pub struct InvalidAppName {}

/// Returns the name of the record of `app` in the packet of `public_key`, or of its apex.
pub(crate) fn record_name(public_key: &[u8; 32], app: Option<&AppName>) -> String {
    let zone = pkarr_name(public_key);
    match app {
        Some(app) => format!("{app}.{zone}"),
        None => zone,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_names_are_short_lowercase_labels() {
        for valid in ["a", "chat", "my-app", "v2", "a-b-c", "0123456789"] {
            assert_eq!(valid.parse::<AppName>().unwrap().as_str(), valid);
        }
        for invalid in [
            "",
            "-a",
            "a-",
            "a--b",
            "xn--a",
            "Chat",
            "a.b",
            "a_b",
            "01234567890",
            "ü",
        ] {
            assert!(invalid.parse::<AppName>().is_err(), "{invalid}");
        }
    }

    #[test]
    fn pkarr_names_are_a_key_after_an_optional_app() {
        let key = iroh_base::SecretKey::from_bytes(&[3; 32]).public();
        let encoded = pkarr_name(key.as_bytes());
        let apex: PkarrName = encoded.parse().unwrap();
        assert_eq!(apex, PkarrName { key, app: None });
        assert_eq!(apex.record_name(), encoded);
        let app: PkarrName = format!("my-app-{encoded}").parse().unwrap();
        assert_eq!(app.key, key);
        assert_eq!(
            app.app.map(|app| app.to_string()).as_deref(),
            Some("my-app")
        );
        assert_eq!(app.record_name(), format!("my-app.{encoded}"));
        assert_eq!(app.to_string().parse::<PkarrName>().unwrap(), app);
        for invalid in [
            String::new(),
            format!("-{encoded}"),
            format!("app{encoded}"),
            format!("app.{encoded}"),
            format!("a--b-{encoded}"),
            format!("Chat-{encoded}"),
            format!("much-too-long-{encoded}"),
            format!("ü-{encoded}"),
            format!("ü{}", &encoded[1..]),
            format!("{}b", "y".repeat(51)),
        ] {
            assert!(invalid.parse::<PkarrName>().is_err(), "{invalid}");
        }
    }
}
