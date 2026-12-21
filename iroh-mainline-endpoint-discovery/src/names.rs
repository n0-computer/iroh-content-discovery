//! Names under a Pkarr key: its apex and its subdomains.

use std::{fmt, str::FromStr};

use iroh_base::PublicKey;
use n0_error::e;

use crate::pkarr_name;

/// Length of a public key in z-base-32.
const ENCODED_KEY_LEN: usize = 52;

/// Longest [`Subdomain`], in bytes.
///
/// A DNS label holds 63 bytes: the subdomain, a `-`, and the key in z-base-32.
pub const MAX_SUBDOMAIN_LEN: usize = 63 - 1 - ENCODED_KEY_LEN;

/// The apex of a Pkarr key, or one of its subdomains.
///
/// It displays and parses as its label, `<z32>` or `<subdomain>-<z32>`.
///
/// # Examples
///
/// ```
/// use iroh_mainline_endpoint_discovery::PkarrName;
///
/// let key = "yj4cnq6xi8ypq5jrdpb6dwzyqqbsh5cm4gpgnjbp7bt6z6fo8m6y";
/// let name: PkarrName = format!("chat-{key}").parse().unwrap();
/// assert_eq!(name.subdomain.unwrap().as_str(), "chat");
/// assert_eq!(name.record_name(), format!("chat.{key}"));
/// assert_eq!(name.to_string(), format!("chat-{key}"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PkarrName {
    /// The key whose signed packet has the record.
    pub key: PublicKey,
    /// The subdomain, or `None` for the apex.
    pub subdomain: Option<Subdomain>,
}

impl PkarrName {
    /// Returns the name of its `HTTPS` record in the key's packet, `<z32>` or `<subdomain>.<z32>`.
    pub fn record_name(&self) -> String {
        record_name(self.key.as_bytes(), self.subdomain.as_ref())
    }
}

impl fmt::Display for PkarrName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(subdomain) = self.subdomain {
            write!(f, "{subdomain}-")?;
        }
        f.write_str(&pkarr_name(self.key.as_bytes()))
    }
}

impl FromStr for PkarrName {
    type Err = InvalidPkarrName;

    /// Parses a label, `<z32>` or `<subdomain>-<z32>`.
    fn from_str(label: &str) -> Result<Self, Self::Err> {
        // z-base-32 has no `-`, so the key is the end of the label.
        let (subdomain, key) = label
            .len()
            .checked_sub(ENCODED_KEY_LEN)
            .and_then(|split| label.split_at_checked(split))
            .ok_or(e!(InvalidPkarrName))?;
        let subdomain = match subdomain {
            "" => None,
            subdomain => subdomain
                .strip_suffix('-')
                .and_then(|subdomain| subdomain.parse::<Subdomain>().ok())
                .map(Some)
                .ok_or(e!(InvalidPkarrName))?,
        };
        let bytes = z32::decode(key.as_bytes())
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .filter(|bytes| pkarr_name(bytes) == key)
            .ok_or(e!(InvalidPkarrName))?;
        let key = PublicKey::from_bytes(&bytes).map_err(|_| e!(InvalidPkarrName))?;
        Ok(Self { key, subdomain })
    }
}

/// Rejection of a string that is not a [`PkarrName`].
#[n0_error::stack_error(derive, add_meta)]
#[error("expected a Pkarr key in canonical z-base-32, or <subdomain>-<key>")]
pub struct InvalidPkarrName {}

/// A single label below a Pkarr key, such as `chat` in `chat.<key>`.
///
/// It has 1 to [`MAX_SUBDOMAIN_LEN`] lowercase letters and digits, in groups
/// joined by single hyphens, such as `chat` or `my-blog`. Its link puts it
/// before the key in one DNS label, `https://<subdomain>-<key>.pkarr.net/`.
/// In the key's signed packet, its `HTTPS` record is named
/// `<subdomain>.<key>`.
///
/// # Examples
///
/// ```
/// use iroh_mainline_endpoint_discovery::Subdomain;
///
/// let subdomain: Subdomain = "my-blog".parse().unwrap();
/// assert_eq!(subdomain.as_str(), "my-blog");
/// assert!("My-Blog".parse::<Subdomain>().is_err());
/// assert!("a--b".parse::<Subdomain>().is_err());
/// assert!("much-too-long".parse::<Subdomain>().is_err());
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Subdomain {
    len: u8,
    bytes: [u8; MAX_SUBDOMAIN_LEN],
}

impl Subdomain {
    /// Returns the label as a string.
    pub fn as_str(&self) -> &str {
        self.bytes
            .get(..usize::from(self.len))
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or_default()
    }
}

impl FromStr for Subdomain {
    type Err = InvalidSubdomain;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        // IDNA reserves labels with `--`, such as `xn--...`, so a subdomain has none.
        let is_valid = (1..=MAX_SUBDOMAIN_LEN).contains(&value.len())
            && value.split('-').all(|group| {
                !group.is_empty()
                    && group
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            });
        let len = u8::try_from(value.len())
            .ok()
            .filter(|_| is_valid)
            .ok_or(e!(InvalidSubdomain))?;
        let mut bytes = [0; MAX_SUBDOMAIN_LEN];
        for (slot, byte) in bytes.iter_mut().zip(value.bytes()) {
            *slot = byte;
        }
        Ok(Self { len, bytes })
    }
}

impl fmt::Display for Subdomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for Subdomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Subdomain({:?})", self.as_str())
    }
}

/// Rejection of a string that is not a [`Subdomain`].
#[n0_error::stack_error(derive, add_meta)]
#[error(
    "a subdomain is 1 to {} lowercase letters and digits, in groups joined by single hyphens",
    MAX_SUBDOMAIN_LEN
)]
pub struct InvalidSubdomain {}

/// Returns the name of the record of `subdomain` in the packet of `public_key`, or of its apex.
pub(crate) fn record_name(public_key: &[u8; 32], subdomain: Option<&Subdomain>) -> String {
    let zone = pkarr_name(public_key);
    match subdomain {
        Some(subdomain) => format!("{subdomain}.{zone}"),
        None => zone,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subdomains_are_short_lowercase_labels() {
        for valid in ["a", "chat", "my-blog", "v2", "a-b-c", "0123456789"] {
            assert_eq!(valid.parse::<Subdomain>().unwrap().as_str(), valid);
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
            assert!(invalid.parse::<Subdomain>().is_err(), "{invalid}");
        }
    }

    #[test]
    fn pkarr_names_are_a_key_after_an_optional_subdomain() {
        let key = iroh_base::SecretKey::from_bytes(&[3; 32]).public();
        let encoded = pkarr_name(key.as_bytes());
        let apex: PkarrName = encoded.parse().unwrap();
        assert_eq!(
            apex,
            PkarrName {
                key,
                subdomain: None
            }
        );
        assert_eq!(apex.record_name(), encoded);
        let blog: PkarrName = format!("my-blog-{encoded}").parse().unwrap();
        assert_eq!(blog.key, key);
        assert_eq!(
            blog.subdomain
                .map(|subdomain| subdomain.to_string())
                .as_deref(),
            Some("my-blog")
        );
        assert_eq!(blog.record_name(), format!("my-blog.{encoded}"));
        assert_eq!(blog.to_string().parse::<PkarrName>().unwrap(), blog);
        for invalid in [
            String::new(),
            format!("-{encoded}"),
            format!("chat{encoded}"),
            format!("chat.{encoded}"),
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
