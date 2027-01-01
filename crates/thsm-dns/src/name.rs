//! Domain names (RFC 1035 §2.3.4, §3.1): stored uncompressed in wire form, compared without
//! regard to ASCII case (RFC 4343).

use std::fmt;
use std::hash::{Hash, Hasher};

/// Longest name in wire form, in bytes, with every length octet and the root label (RFC 1035).
pub const MAX_NAME_LEN: usize = 255;
/// Longest label, in bytes (RFC 1035).
pub const MAX_LABEL_LEN: usize = 63;

/// Why a name was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// A label is empty (two dots in a row) or longer than 63 bytes.
    BadLabel,
    /// The name is longer than 255 bytes in wire form.
    TooLong,
    /// A `\` escape in text form is incomplete or out of range.
    BadEscape,
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NameError::BadLabel => "empty or over-long label",
            NameError::TooLong => "name longer than 255 bytes",
            NameError::BadEscape => "bad escape in name",
        })
    }
}

impl std::error::Error for NameError {}

/// A domain name.
///
/// Held as its uncompressed wire form (length-prefixed labels ending with the empty root label),
/// at most [`MAX_NAME_LEN`] bytes. Labels are arbitrary bytes (DNS-SD instance names are UTF-8
/// with spaces and dots); equality and hashing ignore ASCII case.
#[derive(Clone)]
pub struct Name {
    wire: Vec<u8>,
}

impl Name {
    /// The root name `.`.
    pub fn root() -> Name {
        Name { wire: vec![0] }
    }

    /// Builds a name from its labels, most specific first, without the root label.
    pub fn from_labels<I, L>(labels: I) -> Result<Name, NameError>
    where
        I: IntoIterator<Item = L>,
        L: AsRef<[u8]>,
    {
        let mut wire = Vec::new();
        for label in labels {
            push_label(&mut wire, label.as_ref())?;
        }
        wire.push(0);
        if wire.len() > MAX_NAME_LEN {
            return Err(NameError::TooLong);
        }
        Ok(Name { wire })
    }

    /// Parses a name in text form: labels separated by dots, an optional final dot, `\.` and `\\`
    /// for literal dots and backslashes, `\DDD` for any byte. `""` and `"."` are the root.
    pub fn parse(text: &str) -> Result<Name, NameError> {
        let bytes = text.as_bytes();
        let mut labels: Vec<Vec<u8>> = Vec::new();
        let mut label = Vec::new();
        let mut i = 0;
        if bytes == b"." {
            return Ok(Name::root());
        }
        while i < bytes.len() {
            let b = bytes[i];
            match b {
                b'.' => {
                    if label.is_empty() {
                        return Err(NameError::BadLabel);
                    }
                    labels.push(std::mem::take(&mut label));
                    i += 1;
                }
                b'\\' => {
                    let next = *bytes.get(i + 1).ok_or(NameError::BadEscape)?;
                    if next.is_ascii_digit() {
                        let digits = bytes.get(i + 1..i + 4).ok_or(NameError::BadEscape)?;
                        let mut value: u32 = 0;
                        for d in digits {
                            if !d.is_ascii_digit() {
                                return Err(NameError::BadEscape);
                            }
                            value = value * 10 + u32::from(d - b'0');
                        }
                        let byte = u8::try_from(value).map_err(|_| NameError::BadEscape)?;
                        label.push(byte);
                        i += 4;
                    } else {
                        label.push(next);
                        i += 2;
                    }
                }
                _ => {
                    label.push(b);
                    i += 1;
                }
            }
        }
        if !label.is_empty() {
            labels.push(label);
        }
        Name::from_labels(labels)
    }

    /// Takes a wire form that is known to be valid (internal use by the decoder).
    pub(crate) fn from_wire_unchecked(wire: Vec<u8>) -> Name {
        Name { wire }
    }

    /// The uncompressed wire form.
    pub fn as_wire(&self) -> &[u8] {
        &self.wire
    }

    /// Length of the wire form in bytes.
    pub fn wire_len(&self) -> usize {
        self.wire.len()
    }

    /// Whether this is the root name.
    pub fn is_root(&self) -> bool {
        self.wire.len() == 1
    }

    /// The labels, most specific first, without the root label.
    pub fn labels(&self) -> Labels<'_> {
        Labels {
            wire: &self.wire,
            pos: 0,
        }
    }

    /// Number of labels, the root label not counted.
    pub fn label_count(&self) -> usize {
        self.labels().count()
    }

    /// The most specific label, or `None` for the root.
    pub fn first_label(&self) -> Option<&[u8]> {
        self.labels().next()
    }

    /// The name without its first label (`a.b.c.` gives `b.c.`), or `None` for the root.
    pub fn parent(&self) -> Option<Name> {
        let len = usize::from(*self.wire.first()?);
        if len == 0 {
            return None;
        }
        Some(Name {
            wire: self.wire.get(1 + len..)?.to_vec(),
        })
    }

    /// The name without its first `count` labels; `None` if it has fewer.
    pub fn skip_labels(&self, count: usize) -> Option<Name> {
        let mut pos = 0;
        for _ in 0..count {
            let len = usize::from(*self.wire.get(pos)?);
            if len == 0 {
                return None;
            }
            pos += 1 + len;
        }
        Some(Name {
            wire: self.wire.get(pos..)?.to_vec(),
        })
    }

    /// Whether `suffix` is this name or one of its ancestors (`a.b.c.` ends with `b.c.`).
    pub fn ends_with(&self, suffix: &Name) -> bool {
        self.suffix_offset(suffix).is_some()
    }

    /// Whether this name is strictly below `parent` (ends with it and is longer).
    pub fn is_subdomain_of(&self, parent: &Name) -> bool {
        self.wire.len() > parent.wire.len() && self.ends_with(parent)
    }

    fn suffix_offset(&self, suffix: &Name) -> Option<usize> {
        let start = self.wire.len().checked_sub(suffix.wire.len())?;
        let mut pos = 0;
        while pos < start {
            pos += 1 + usize::from(*self.wire.get(pos)?);
        }
        if pos != start {
            return None;
        }
        self.wire
            .get(start..)?
            .eq_ignore_ascii_case(&suffix.wire)
            .then_some(start)
    }

    /// The labels before `suffix` as a name of their own (`a.b.c.` less `c.` is `a.b.`).
    pub fn strip_suffix(&self, suffix: &Name) -> Option<Name> {
        let start = self.suffix_offset(suffix)?;
        let mut wire = self.wire.get(..start)?.to_vec();
        wire.push(0);
        Some(Name { wire })
    }

    /// This name's labels followed by `suffix` (`a.` joined with `b.c.` is `a.b.c.`).
    pub fn join(&self, suffix: &Name) -> Result<Name, NameError> {
        let mut wire = Vec::with_capacity(self.wire.len() + suffix.wire.len());
        wire.extend_from_slice(self.wire.get(..self.wire.len() - 1).unwrap_or_default());
        wire.extend_from_slice(&suffix.wire);
        if wire.len() > MAX_NAME_LEN {
            return Err(NameError::TooLong);
        }
        Ok(Name { wire })
    }

    /// `label` followed by this name.
    pub fn prepend(&self, label: &[u8]) -> Result<Name, NameError> {
        let mut wire = Vec::with_capacity(self.wire.len() + label.len() + 1);
        push_label(&mut wire, label)?;
        wire.extend_from_slice(&self.wire);
        if wire.len() > MAX_NAME_LEN {
            return Err(NameError::TooLong);
        }
        Ok(Name { wire })
    }

    /// Replaces the suffix `from` with `to` (`a.default.service.arpa.` to `a.local.`); `None` if
    /// the name does not end with `from` or the result is too long.
    pub fn replace_suffix(&self, from: &Name, to: &Name) -> Option<Name> {
        self.strip_suffix(from)?.join(to).ok()
    }
}

fn push_label(wire: &mut Vec<u8>, label: &[u8]) -> Result<(), NameError> {
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return Err(NameError::BadLabel);
    }
    // The length fits in a byte: checked just above.
    wire.push(label.len() as u8);
    wire.extend_from_slice(label);
    if wire.len() >= MAX_NAME_LEN {
        return Err(NameError::TooLong);
    }
    Ok(())
}

/// Iterator over a name's labels, made by [`Name::labels`].
pub struct Labels<'a> {
    wire: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(*self.wire.get(self.pos)?);
        if len == 0 {
            return None;
        }
        let label = self.wire.get(self.pos + 1..self.pos + 1 + len)?;
        self.pos += 1 + len;
        Some(label)
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Name) -> bool {
        // Length octets are at most 63, below the ASCII letters, so a case-insensitive
        // comparison of the whole wire form compares labels and their boundaries.
        self.wire.eq_ignore_ascii_case(&other.wire)
    }
}

impl Eq for Name {}

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for b in &self.wire {
            state.write_u8(b.to_ascii_lowercase());
        }
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        for label in self.labels() {
            write_label(f, label)?;
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

/// Writes one label in text form with the escapes [`Name::parse`] reads.
pub(crate) fn write_label(f: &mut impl fmt::Write, label: &[u8]) -> fmt::Result {
    match std::str::from_utf8(label) {
        Ok(text) => {
            for c in text.chars() {
                match c {
                    '.' => f.write_str("\\.")?,
                    '\\' => f.write_str("\\\\")?,
                    c if c.is_control() => {
                        let mut buf = [0u8; 4];
                        for b in c.encode_utf8(&mut buf).bytes() {
                            write!(f, "\\{b:03}")?;
                        }
                    }
                    c => f.write_char(c)?,
                }
            }
        }
        Err(_) => {
            for &b in label {
                match b {
                    b'.' => f.write_str("\\.")?,
                    b'\\' => f.write_str("\\\\")?,
                    0x21..=0x7e | b' ' => f.write_char(char::from(b))?,
                    _ => write!(f, "\\{b:03}")?,
                }
            }
        }
    }
    Ok(())
}

/// The text form of one label (for instance labels in events and the API).
pub fn label_to_string(label: &[u8]) -> String {
    let mut s = String::new();
    // Writing to a String does not fail.
    let _ = write_label(&mut s, label);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn parse_and_display() {
        assert_eq!(n("default.service.arpa.").to_string(), "default.service.arpa.");
        assert_eq!(n("default.service.arpa").to_string(), "default.service.arpa.");
        assert_eq!(n(".").to_string(), ".");
        assert!(n("").is_root());
        let inst = n("My Lamp \\(2\\)\\.x._hap._tcp.local");
        assert_eq!(inst.first_label().unwrap(), b"My Lamp (2).x");
        assert_eq!(inst.to_string(), "My Lamp (2)\\.x._hap._tcp.local.");
        assert_eq!(Name::parse(&inst.to_string()).unwrap(), inst);
        assert_eq!(n("a\\046b").first_label().unwrap(), b"a.b");
        assert_eq!(Name::parse("a..b"), Err(NameError::BadLabel));
        assert_eq!(Name::parse("a\\9"), Err(NameError::BadEscape));
        assert_eq!(Name::parse("a\\999"), Err(NameError::BadEscape));
        let long = "a".repeat(64);
        assert_eq!(Name::parse(&long), Err(NameError::BadLabel));
        let many = ["abcdefghi"; 30].join(".");
        assert_eq!(Name::parse(&many), Err(NameError::TooLong));
        let utf8 = n("Küche._hap._tcp.local.");
        assert_eq!(utf8.to_string(), "Küche._hap._tcp.local.");
    }

    #[test]
    fn case_insensitive() {
        use std::collections::hash_map::DefaultHasher;
        let a = n("Host.Default.Service.ARPA.");
        let b = n("host.default.service.arpa.");
        assert_eq!(a, b);
        let hash = |x: &Name| {
            let mut h = DefaultHasher::new();
            x.hash(&mut h);
            h.finish()
        };
        assert_eq!(hash(&a), hash(&b));
        assert_ne!(n("ab.c."), n("a.bc."));
    }

    #[test]
    fn suffixes() {
        let domain = n("default.service.arpa.");
        let host = n("Host1.DEFAULT.service.arpa.");
        assert!(host.ends_with(&domain));
        assert!(host.is_subdomain_of(&domain));
        assert!(!domain.is_subdomain_of(&domain));
        assert!(domain.ends_with(&domain));
        assert!(!n("xdefault.service.arpa.").ends_with(&domain));
        assert!(host.ends_with(&Name::root()));
        assert_eq!(host.strip_suffix(&domain).unwrap(), n("host1."));
        let local = n("local.");
        assert_eq!(host.replace_suffix(&domain, &local).unwrap(), n("host1.local."));
        assert_eq!(n("a.b.c.").parent().unwrap(), n("b.c."));
        assert_eq!(n("a.b.c.").skip_labels(2).unwrap(), n("c."));
        assert!(n("a.b.c.").skip_labels(4).is_none());
        assert_eq!(n("b.c.").prepend(b"a").unwrap(), n("a.b.c."));
        assert_eq!(n("a.").join(&n("b.c.")).unwrap(), n("a.b.c."));
        assert_eq!(n("a.b.c.").label_count(), 3);
        assert!(Name::root().parent().is_none());
    }
}
