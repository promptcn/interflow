//! A request-body ceiling in nginx's size syntax — the typed value behind
//! `[[route]] max_body_size`.
//!
//! The manifest is where text becomes structure, so this is where a size is
//! parsed — once. Whatever reads a [`BodySizeLimit`] afterwards (the
//! front-proxy renderer, `plan validate`, the manifest editor) holds a value
//! that is already a size, already inside nginx's range and already a real
//! ceiling. Nothing downstream re-parses the text or re-checks the rules, and
//! none of it can be handed a value that would break them.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// The largest size nginx parses for a `size` parameter: its `off_t`.
const MAX_BYTES: u64 = 9_223_372_036_854_775_807;

/// A request-body ceiling, written the way nginx writes sizes: decimal
/// digits with an optional `k` / `m` / `g` suffix (case-insensitive).
///
/// Two things never exist as this type: text that is not a size, and nginx's
/// `0` ("no ceiling"). The rendered directive is the only place the value is
/// ever spoken again, so a public route cannot end up with an unparsable — or
/// an unlimited — front proxy by way of its manifest.
///
/// The value is canonical: `"100M"`, `"102400K"` and `"104857600"` are one
/// ceiling and print the same way (`100m`). A rendered artifact is a function
/// of what was declared, not of how it was spelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BodySizeLimit(u64);

impl BodySizeLimit {
    /// A ceiling of exactly `bytes` bytes. Zero is nginx's "no ceiling" and
    /// anything past nginx's `off_t` is unparsable there — both fail to
    /// compile, so a constant is exactly as valid as a parsed value.
    pub const fn from_bytes(bytes: u64) -> Self {
        assert!(
            bytes > 0 && bytes <= MAX_BYTES,
            "a request-body ceiling must be between 1 byte and nginx's off_t"
        );
        Self(bytes)
    }

    /// A ceiling of exactly `mib` mebibytes.
    pub const fn from_mib(mib: u64) -> Self {
        Self::from_bytes(mib * MIB)
    }

    /// The ceiling in bytes.
    pub const fn as_bytes(self) -> u64 {
        self.0
    }
}

/// Why text is not a [`BodySizeLimit`]. Every variant fails closed: the
/// value is rendered into the front proxy's config, so it is never guessed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BodySizeParseError {
    /// Not nginx size syntax.
    #[error(
        "invalid size {0:?}: expected digits with an optional k / m / g suffix \
         (e.g. \"25m\", \"1g\")"
    )]
    Invalid(String),
    /// Beyond what nginx accepts for a size.
    #[error("size {0:?} is larger than nginx accepts for a size")]
    TooLarge(String),
    /// nginx's `0`: it removes the ceiling instead of setting one.
    #[error(
        "size {0:?} removes the request-body ceiling — declare the backend's own \
         upload limit instead"
    )]
    Unlimited(String),
}

impl FromStr for BodySizeLimit {
    type Err = BodySizeParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        // A trailing unit is syntax only when digits precede it (`m` alone
        // is not a size). Every unit is ASCII, so the slice splits at a byte.
        let (digits, scale) = match text.as_bytes() {
            [digits @ .., b'k' | b'K'] => (digits, KIB),
            [digits @ .., b'm' | b'M'] => (digits, MIB),
            [digits @ .., b'g' | b'G'] => (digits, GIB),
            _ => (text.as_bytes(), 1),
        };
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return Err(BodySizeParseError::Invalid(text.to_owned()));
        }
        // Saturating on purpose: whatever spells its way past nginx's range
        // earns the same "too large" verdict.
        let number = digits.iter().fold(0u64, |value, digit| {
            value
                .saturating_mul(10)
                .saturating_add(u64::from(*digit - b'0'))
        });
        match number.saturating_mul(scale) {
            0 => Err(BodySizeParseError::Unlimited(text.to_owned())),
            bytes if bytes <= MAX_BYTES => Ok(Self(bytes)),
            _ => Err(BodySizeParseError::TooLarge(text.to_owned())),
        }
    }
}

impl fmt::Display for BodySizeLimit {
    /// The canonical spelling: the largest unit that divides the ceiling
    /// exactly, else plain bytes. Never rounds, so it always parses back.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (unit, suffix) in [(GIB, 'g'), (MIB, 'm'), (KIB, 'k')] {
            if self.0.is_multiple_of(unit) {
                return write!(f, "{}{suffix}", self.0 / unit);
            }
        }
        write!(f, "{}", self.0)
    }
}

/// The manifest spelling is the string a person wrote (`"25m"`), never the
/// byte count — a bare integer is rejected like any other non-size.
impl Serialize for BodySizeLimit {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for BodySizeLimit {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_str(&value).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use proptest::{prop_assert, prop_assert_eq, proptest};

    #[test]
    fn nginx_size_syntax_parses() {
        for (text, bytes) in [
            ("25m", 25 * MIB),
            ("100M", 100 * MIB),
            ("1g", GIB),
            ("512K", 512 * KIB),
            ("1048576", MIB),
            ("1k", KIB),
            ("1023", 1023),
            ("0075m", 75 * MIB),
            ("9223372036854775807", MAX_BYTES),
        ] {
            assert_eq!(
                text.parse::<BodySizeLimit>()
                    .ok()
                    .map(BodySizeLimit::as_bytes),
                Some(bytes),
                "{text:?} must parse to {bytes} bytes"
            );
        }
    }

    #[test]
    fn everything_else_is_refused_and_says_why() {
        for text in [
            "", "m", "1.5m", "-1", "+5", " 5m", "5m ", "1m;", "1m\n}", "1mb", "0x10", "1e3", "1t",
            "１０m", "１", "٥m",
        ] {
            assert_eq!(
                text.parse::<BodySizeLimit>().unwrap_err(),
                BodySizeParseError::Invalid(text.to_owned()),
                "{text:?} is not size syntax"
            );
        }
        // nginx's "no ceiling", in every spelling.
        for text in ["0", "00", "0m", "0k", "0g"] {
            assert_eq!(
                text.parse::<BodySizeLimit>().unwrap_err(),
                BodySizeParseError::Unlimited(text.to_owned()),
                "{text:?} must be refused as unlimited"
            );
        }
        // Past nginx's off_t: one over, one unit over, and an absurd count.
        for text in [
            "9223372036854775808",
            "8589934592g",
            "18446744073709551616",
            "99999999999999999999999999999999999999999",
        ] {
            assert_eq!(
                text.parse::<BodySizeLimit>().unwrap_err(),
                BodySizeParseError::TooLarge(text.to_owned()),
                "{text:?} must be refused as too large"
            );
        }
    }

    #[test]
    fn spelling_is_canonical_and_value_only() {
        for (bytes, text) in [
            (1, "1"),
            (1023, "1023"),
            (KIB, "1k"),
            (1536, "1536"),
            (512 * KIB, "512k"),
            (MIB, "1m"),
            (25 * MIB, "25m"),
            (100 * MIB, "100m"),
            (GIB, "1g"),
            (MAX_BYTES, "9223372036854775807"),
        ] {
            assert_eq!(BodySizeLimit::from_bytes(bytes).to_string(), text);
        }
        // One ceiling, four spellings: equal values print identically, so
        // respelling a route changes nothing that gets rendered.
        let spelled = ["100M", "100m", "102400K", "104857600"]
            .map(|text| text.parse::<BodySizeLimit>().unwrap());
        assert!(spelled.iter().all(|size| *size == spelled[0]));
        assert_eq!(
            spelled.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["100m"; 4]
        );
    }

    /// The value is spoken again in exactly one place — an nginx directive
    /// line — so what it prints must be a single token: no whitespace, no
    /// `;`, no way to end the directive early and start another.
    #[test]
    fn the_spelling_is_one_directive_token() {
        for bytes in [1u64, 1023, 1024, 1536, MIB, 100 * MIB, GIB, MAX_BYTES] {
            let text = BodySizeLimit::from_bytes(bytes).to_string();
            assert!(
                text.bytes()
                    .all(|b| b.is_ascii_digit() || b == b'k' || b == b'm' || b == b'g'),
                "{text:?} must be one token"
            );
        }
    }

    #[test]
    fn the_manifest_form_is_a_string() {
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct Route {
            #[serde(default, skip_serializing_if = "Option::is_none")]
            max_body_size: Option<BodySizeLimit>,
        }
        let route: Route = toml::from_str(r#"max_body_size = "25M""#).unwrap();
        assert_eq!(
            route.max_body_size.map(BodySizeLimit::as_bytes),
            Some(25 * MIB)
        );
        // The document spelling survives the round trip only as the value.
        let again = toml::to_string(&route).unwrap();
        assert_eq!(again.trim(), "max_body_size = \"25m\"");

        let absent: Route = toml::from_str("").unwrap();
        assert_eq!(absent.max_body_size, None);
        assert_eq!(
            toml::to_string(&absent).unwrap().trim(),
            "",
            "absent stays absent"
        );

        let chain = |text: &str| format!("{:?}", toml::from_str::<Route>(text).unwrap_err());
        assert!(chain("max_body_size = 100").contains("expected a string"));
        assert!(chain("max_body_size = \"0\"").contains("removes the request-body ceiling"));
        assert!(chain("max_body_size = \"1m;\"").contains("invalid size"));
    }

    proptest! {
        /// Every ceiling survives the round trip through its own spelling,
        /// and the spelling is a fixed point of it. The range is exactly what
        /// [`BodySizeLimit::from_bytes`] admits — a wider range is how the
        /// constructor was caught admitting values nginx cannot parse.
        #[test]
        fn every_ceiling_round_trips_through_its_spelling(bytes in 1u64..=MAX_BYTES) {
            let limit = BodySizeLimit::from_bytes(bytes);
            let text = limit.to_string();
            let parsed = text.parse::<BodySizeLimit>().unwrap();
            prop_assert_eq!(parsed, limit);
            prop_assert_eq!(parsed.to_string(), text);
        }

        /// Text that parses is text nginx would take as a size: its
        /// canonical spelling is a single token inside nginx's range.
        #[test]
        fn whatever_parses_is_renderable(
            digits in "[0-9]{1,24}",
            unit in "(|[kKmMgGtT])",
            junk in "(.{0,3})",
        ) {
            let text = format!("{junk}{digits}{unit}");
            let Ok(limit) = text.parse::<BodySizeLimit>() else {
                return Ok(());
            };
            let spelled = limit.to_string();
            prop_assert!(spelled.bytes().all(|b| b.is_ascii_alphanumeric()));
            prop_assert!(limit.as_bytes() > 0 && limit.as_bytes() <= MAX_BYTES);
        }
    }
}
