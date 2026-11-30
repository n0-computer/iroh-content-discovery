//! The membership tags: one raw tag per blob and group.
//!
//! A blob used in group `g` has the tag `cache/<g>/<hash>`, and a blob used
//! without a group has `cache/<hash>`. Earlier versions of the crate used the
//! second form for every blob, so their tags are entries without a group.
//! The tags are the source of truth for what the cache holds: they keep the
//! blobs from garbage collection, and they survive a lost state file.
//!
//! Group names may contain any character. `%` and `/` are escaped in tag
//! names, so that a group name never reads as a hash or as another group.

use iroh_blobs::{Hash, api::Tag};

/// Prefix of every membership tag.
pub(crate) const PREFIX: &str = "cache/";

/// A change to the membership tags, applied in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TagOp {
    /// Sets the tag to the raw blob.
    Set(Tag, Hash),
    /// Deletes one tag.
    Delete(Tag),
    /// Deletes every tag that starts with these bytes.
    DeletePrefix(Vec<u8>),
}

/// Returns the membership tag of `hash` in `group`, or without a group.
pub(crate) fn name(group: Option<&str>, hash: Hash) -> Tag {
    match group {
        Some(group) => Tag::from(format!("{PREFIX}{}/{hash}", escape(group))),
        None => Tag::from(format!("{PREFIX}{hash}")),
    }
}

/// Returns the prefix of every membership tag of `group`.
pub(crate) fn group_prefix(group: &str) -> Vec<u8> {
    format!("{PREFIX}{}/", escape(group)).into_bytes()
}

/// Returns the group that a membership tag names, or `None` for no group.
///
/// Returns `Err` if the name is not a membership tag.
pub(crate) fn group_of(name: &Tag) -> Result<Option<String>, ()> {
    let rest = name.0.strip_prefix(PREFIX.as_bytes()).ok_or(())?;
    let rest = std::str::from_utf8(rest).map_err(|_| ())?;
    match rest.rsplit_once('/') {
        Some((group, _)) => unescape(group).map(Some),
        None => Ok(None),
    }
}

/// Returns whether `name` is a membership tag, by its prefix.
pub(crate) fn is_membership(name: &Tag) -> bool {
    name.0.starts_with(PREFIX.as_bytes())
}

fn escape(group: &str) -> String {
    group.replace('%', "%25").replace('/', "%2F")
}

fn unescape(group: &str) -> Result<String, ()> {
    let mut out = String::with_capacity(group.len());
    let mut rest = group;
    while let Some(index) = rest.find('%') {
        out.push_str(&rest[..index]);
        match rest.get(index..index + 3) {
            Some("%25") => out.push('%'),
            Some("%2F") => out.push('/'),
            _ => return Err(()),
        }
        rest = &rest[index + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_carry_the_group() {
        let hash = Hash::new(b"a");
        assert_eq!(name(None, hash), Tag::from(format!("cache/{hash}")));
        assert_eq!(
            name(Some("example.org"), hash),
            Tag::from(format!("cache/example.org/{hash}"))
        );
        assert_eq!(group_of(&name(None, hash)), Ok(None));
        assert_eq!(
            group_of(&name(Some("example.org"), hash)),
            Ok(Some("example.org".to_owned()))
        );
        assert_eq!(group_of(&Tag::from("offline/x")), Err(()));
    }

    #[test]
    fn slashes_and_percent_signs_are_escaped() {
        let hash = Hash::new(b"a");
        for group in ["a/b", "100%", "%2F", "", "/"] {
            let tag = name(Some(group), hash);
            assert_eq!(group_of(&tag), Ok(Some(group.to_owned())), "{tag:?}");
            assert!(tag.0.starts_with(&group_prefix(group)));
        }
        // A group prefix does not match a group that starts the same.
        assert!(!name(Some("ab"), hash).0.starts_with(&group_prefix("a")));
        assert!(!name(None, hash).0.starts_with(&group_prefix("a")));
    }
}
