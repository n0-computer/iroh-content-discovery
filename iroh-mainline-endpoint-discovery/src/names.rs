//! Names under a Pkarr key: its apex and its subdomains.

use std::{fmt, str::FromStr};

use arrayvec::ArrayString;
use iroh_base::PublicKey;
use n0_error::e;
use simple_dns::{
    CLASS, ResourceRecord,
    rdata::{RData, SVCB},
};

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
        let key = self.key.to_z32();
        match self.subdomain {
            Some(subdomain) => format!("{subdomain}.{key}"),
            None => key,
        }
    }

    /// Returns the hostname serving this name on the local gateway.
    pub fn local_host(&self) -> String {
        let key = self.key.to_z32();
        match self.subdomain {
            Some(subdomain) => format!("{subdomain}.pkarr-{key}.localhost"),
            None => format!("pkarr-{key}.localhost"),
        }
    }

    /// Returns the HTTPS data of an Internet-class record matching this name.
    pub fn https_record<'a, 'packet>(
        &self,
        record: &'a ResourceRecord<'packet>,
    ) -> Option<&'a SVCB<'packet>> {
        let RData::HTTPS(https) = &record.rdata else {
            return None;
        };
        if record.class != CLASS::IN {
            return None;
        }
        let key = self.key.to_z32();
        let labels = self
            .subdomain
            .iter()
            .map(Subdomain::as_str)
            .chain([key.as_str()]);
        let mut wire_labels = record.name.iter();
        for label in labels {
            if !wire_labels
                .next()?
                .as_ref()
                .eq_ignore_ascii_case(label.as_bytes())
            {
                return None;
            }
        }
        wire_labels.next().is_none().then_some(&https.0)
    }
}

impl fmt::Display for PkarrName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(subdomain) = self.subdomain {
            write!(f, "{subdomain}-")?;
        }
        f.write_str(&self.key.to_z32())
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
        let key = PublicKey::from_z32(key).map_err(|_| e!(InvalidPkarrName))?;
        Ok(Self { key, subdomain })
    }
}

/// An invalid Pkarr name.
#[n0_error::stack_error(derive, add_meta)]
#[error("expected a Pkarr key in canonical z-base-32, or <subdomain>-<key>")]
pub struct InvalidPkarrName {}

/// A single label below a Pkarr key, such as `chat` in `chat.<key>`.
///
/// It has 1 to [`MAX_SUBDOMAIN_LEN`] lowercase letters and digits, in groups
/// joined by single hyphens, such as `chat` or `my-blog`. Its link puts it
/// before the key in one DNS label, `https://<subdomain>-<key>.pkarr.net/`.
/// The signed packet uses the record owner `<subdomain>.<key>`.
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
    label: ArrayString<MAX_SUBDOMAIN_LEN>,
}

impl Subdomain {
    /// Returns the label as a string.
    pub fn as_str(&self) -> &str {
        self.label.as_str()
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
        if !is_valid {
            return Err(e!(InvalidSubdomain));
        }
        let label = ArrayString::from(value).map_err(|_| e!(InvalidSubdomain))?;
        Ok(Self { label })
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

/// An invalid Pkarr subdomain.
#[n0_error::stack_error(derive, add_meta)]
#[error(
    "a subdomain is 1 to {} lowercase letters and digits, in groups joined by single hyphens",
    MAX_SUBDOMAIN_LEN
)]
pub struct InvalidSubdomain {}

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
        let encoded = key.to_z32();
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
