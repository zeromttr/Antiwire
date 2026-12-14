//! The normalized domain name a response-cache key owns.
//!
//! Every query builds a key, so the name is a [`SmolStr`]: names up to 23
//! bytes, most of those asked, are held inline, and a longer one in one shared
//! allocation that a clone does not copy.

use hickory_proto::rr::Name;
use smol_str::{SmolStr, SmolStrBuilder};

/// Normalizes `name` (lowercase, no trailing dot).
///
/// Labels made only of hostname-safe bytes are copied straight from Hickory's
/// label storage; anything else defers to `Name::to_ascii` so the key matches
/// what [`Name::from_ascii`] will parse back for prefetch.
pub(crate) fn from_name(name: &Name) -> SmolStr {
    let mut key = SmolStrBuilder::new();
    for (index, label) in name.iter().enumerate() {
        let Some(label) = plain_label(label) else {
            return from_presentation(name.to_ascii());
        };
        if index > 0 {
            key.push('.');
        }
        for character in label.chars() {
            key.push(character.to_ascii_lowercase());
        }
    }
    key.finish()
}

/// Builds a key from a presentation-form name, dropping one trailing dot.
pub(crate) fn from_presentation(mut name: String) -> SmolStr {
    if name.ends_with('.') {
        name.pop();
    }
    name.make_ascii_lowercase();
    SmolStr::new(name)
}

/// Bytes a key holds outside its own `size_of`, for cache weighting.
pub(crate) fn heap_bytes(key: &SmolStr) -> usize {
    if key.is_heap_allocated() {
        key.len()
    } else {
        0
    }
}

/// `label` as text when Hickory's ASCII presentation of it is its own bytes.
///
/// Mirrors the unescaped set in `hickory_proto::rr::domain::Label::write_ascii`:
/// alphanumerics and `_` anywhere, `-` except first, `*` only first.
fn plain_label(label: &[u8]) -> Option<&str> {
    let (&first, rest) = label.split_first()?;
    let plain = (first.is_ascii_alphanumeric() || first == b'_' || first == b'*')
        && rest
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    // Every byte checked above is ASCII, so this cannot fail.
    plain.then(|| std::str::from_utf8(label).ok()).flatten()
}

#[cfg(test)]
mod tests {
    use std::hash::{Hash, Hasher};

    use super::*;

    fn to_ascii_normalized(name: &Name) -> String {
        let mut ascii = name.to_ascii();
        if ascii.ends_with('.') {
            ascii.pop();
        }
        ascii.make_ascii_lowercase();
        ascii
    }

    #[test]
    fn plain_names_match_hickory_presentation() {
        for text in [
            "example.test.",
            "ExAmPlE.TeSt.",
            "_dmarc.example.test.",
            "*.wildcard.test.",
            "xn--e1afmkfd.xn--p1ai.",
            "Long-Ish.SubDomain.ExAmPlE.example.",
            "a.",
            ".",
        ] {
            let name = Name::from_ascii(text).expect("name");
            assert_eq!(from_name(&name), to_ascii_normalized(&name), "{text}");
        }
    }

    #[test]
    fn short_names_stay_inline() {
        let key = from_name(&Name::from_ascii("Clients4.Google.com.").expect("name"));
        assert!(!key.is_heap_allocated());
        assert_eq!(heap_bytes(&key), 0);
    }

    #[test]
    fn escaped_labels_fall_back_to_hickory_presentation() {
        // A dot inside a label, a space, and a leading dash all escape in
        // Hickory's ASCII form, so the raw-bytes fast path must step aside.
        let mut name = Name::from_labels([
            b"we.ird".as_slice(),
            b"a b".as_slice(),
            b"-dash".as_slice(),
            b"test".as_slice(),
        ])
        .expect("labels");
        name.set_fqdn(true);
        let key = from_name(&name);
        assert!(key.contains("\\."), "escapes survive: {key}");
        assert_eq!(key, to_ascii_normalized(&name));
    }

    #[test]
    fn long_names_are_weighed_by_their_length() {
        let long = "x".repeat(64);
        let heap = from_presentation(long.clone());
        assert!(heap.is_heap_allocated());
        assert_eq!(heap_bytes(&heap), long.len());
        assert_eq!(heap, from_presentation(long));
    }

    #[test]
    fn equality_and_hash_follow_the_string() {
        use std::collections::hash_map::DefaultHasher;

        let hash = |value: &dyn Fn(&mut DefaultHasher)| {
            let mut hasher = DefaultHasher::new();
            value(&mut hasher);
            hasher.finish()
        };
        let a = from_presentation("example.test".to_owned());
        let b = from_presentation("Example.Test.".to_owned());
        assert_eq!(a, b);
        assert_ne!(a, from_presentation("example.tests".to_owned()));
        assert_eq!(
            hash(&|hasher| a.hash(hasher)),
            hash(&|hasher| "example.test".hash(hasher)),
            "a key hashes like the plain string it holds"
        );
    }

    #[test]
    fn keys_support_string_lookup_and_preserve_unicode() {
        use std::collections::HashMap;

        let text = format!("{}é", "x".repeat(40));
        let key = from_presentation(text.clone());
        assert_eq!(key.to_string(), text);
        let keys = HashMap::from([(key, 7)]);
        assert_eq!(keys.get(text.as_str()), Some(&7));
    }
}
