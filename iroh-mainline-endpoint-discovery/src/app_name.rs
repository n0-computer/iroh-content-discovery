//! Names of apps that a Pkarr key publishes besides its apex.

use std::{fmt, str::FromStr};

use n0_error::e;

/// Longest [`AppName`], in bytes.
///
/// A DNS label holds 63 bytes: the app name, a `-`, and the 52 characters of
/// the key in z-base-32.
pub const MAX_APP_NAME_LEN: usize = 10;

/// The name of an app that a Pkarr key publishes besides its apex.
///
/// An app name is 1 to [`MAX_APP_NAME_LEN`] lowercase letters and digits, in
/// groups joined by single hyphens, such as `chat` or `my-app`.
///
/// A link puts the app before the key in one DNS label:
/// `https://<app>-<key>.pkarr.net/`. The certificate for `*.pkarr.net` then
/// covers it, which a deeper name such as `<app>.<key>.pkarr.net` would need
/// a certificate of its own for. z-base-32 has no `-`, so the key is always
/// the last 52 characters of the label. In the key's signed packet, the
/// app's `HTTPS` record is named `<app>.<key>`, as DNS names a subdomain.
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
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AppName {
    len: u8,
    bytes: [u8; MAX_APP_NAME_LEN],
}

impl AppName {
    /// Returns the name as a string.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..usize::from(self.len)]).expect("checked ASCII")
    }
}

impl FromStr for AppName {
    type Err = InvalidAppName;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        // No `--`: it would make labels such as `xn--...`, which IDNA reserves.
        let valid = (1..=MAX_APP_NAME_LEN).contains(&value.len())
            && value.split('-').all(|group| {
                !group.is_empty()
                    && group
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            });
        if !valid {
            return Err(e!(InvalidAppName));
        }
        let mut bytes = [0; MAX_APP_NAME_LEN];
        bytes[..value.len()].copy_from_slice(value.as_bytes());
        Ok(Self {
            len: value.len() as u8,
            bytes,
        })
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
#[error("an app name is 1 to 10 lowercase letters and digits, in groups joined by single hyphens")]
pub struct InvalidAppName {}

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
}
