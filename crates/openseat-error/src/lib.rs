//! The OpenSeat error envelope, shared by the Hub and the Registry
//! (spine AD-2, AD-24; arch-epic E01 AD-41).
//!
//! Every error is one [`Error`] value `{code, fault, message, detail}`. The
//! code type is the product's own: a product declares its table with
//! [`codes!`], which implements [`Code`] for it. Developed in-workspace until
//! `openseat-common` is released; extraction is a move.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Who has to act for the error to go away.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fault {
    /// The request was wrong in itself.
    Caller,
    /// The package, or whoever published it.
    Publisher,
    /// The server's configuration or its host.
    Operator,
    /// The registry itself.
    Registry,
    /// An upstream the registry depends on.
    Upstream,
}

impl Fault {
    pub const fn as_str(self) -> &'static str {
        match self {
            Fault::Caller => "caller",
            Fault::Publisher => "publisher",
            Fault::Operator => "operator",
            Fault::Registry => "registry",
            Fault::Upstream => "upstream",
        }
    }
}

/// A stable `<area>.<reason>` code of one product's table.
pub trait Code: Copy + Eq + fmt::Debug + fmt::Display + Send + Sync + 'static {
    /// Every code, in the order of the table.
    fn all() -> &'static [Self];
    /// The code as it appears in responses, events and logs.
    fn as_str(self) -> &'static str;
    /// The HTTP status, for codes that are themselves a response; `None`
    /// for codes that only appear as an event reason or a startup error.
    fn http_status(self) -> Option<u16>;
    /// Who has to act.
    fn fault(self) -> Fault;
    /// The code for its text.
    fn parse(text: &str) -> Option<Self>;
}

/// Declares a product's code table: an enum `$name` with one variant per
/// row, serialised as its text, implementing [`Code`].
///
/// ```
/// openseat_error::codes! {
///     /// Codes of an example product.
///     pub enum ExampleCode {
///         RequestInvalid => "request.invalid", Some(400), Caller;
///         StoreUnavailable => "store.unavailable", Some(503), Operator;
///     }
/// }
/// use openseat_error::Code;
/// assert_eq!(ExampleCode::RequestInvalid.as_str(), "request.invalid");
/// ```
#[macro_export]
macro_rules! codes {
    ($(#[$meta:meta])* $vis:vis enum $name:ident {
        $( $variant:ident => $text:literal, $http:expr, $fault:ident; )*
    }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        $vis enum $name {
            $( $variant, )*
        }

        impl $name {
            /// Every code, in the order of the table.
            pub const ALL: &'static [$name] = &[ $( $name::$variant, )* ];

            pub const fn as_str(self) -> &'static str {
                match self { $( $name::$variant => $text, )* }
            }

            pub const fn http_status(self) -> Option<u16> {
                match self { $( $name::$variant => $http, )* }
            }

            pub const fn fault(self) -> $crate::Fault {
                match self { $( $name::$variant => $crate::Fault::$fault, )* }
            }
        }

        impl $crate::Code for $name {
            fn all() -> &'static [Self] { Self::ALL }
            fn as_str(self) -> &'static str { $name::as_str(self) }
            fn http_status(self) -> Option<u16> { $name::http_status(self) }
            fn fault(self) -> $crate::Fault { $name::fault(self) }
            fn parse(text: &str) -> Option<Self> {
                match text {
                    $( $text => Some($name::$variant), )*
                    _ => None,
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $crate::UnknownCode;
            fn from_str(s: &str) -> ::std::result::Result<Self, $crate::UnknownCode> {
                <$name as $crate::Code>::parse(s).ok_or($crate::UnknownCode)
            }
        }

        impl $crate::serde::Serialize for $name {
            fn serialize<S: $crate::serde::Serializer>(&self, s: S) -> ::std::result::Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> $crate::serde::Deserialize<'de> for $name {
            fn deserialize<D: $crate::serde::Deserializer<'de>>(d: D) -> ::std::result::Result<Self, D::Error> {
                let text = <::std::string::String as $crate::serde::Deserialize>::deserialize(d)?;
                <$name as $crate::Code>::parse(&text).ok_or_else(|| {
                    <D::Error as $crate::serde::de::Error>::custom(format!("unknown code `{text}`"))
                })
            }
        }
    };
}

#[doc(hidden)]
pub use serde;

/// A text that is not one of the known codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownCode;

impl fmt::Display for UnknownCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown error code")
    }
}

impl std::error::Error for UnknownCode {}

/// An error as the API returns it and the CLI prints it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(bound(serialize = "C: Serialize", deserialize = "C: Deserialize<'de>"))]
pub struct Error<C> {
    pub code: C,
    pub fault: Fault,
    /// One sentence for a person. Never contains a token.
    pub message: String,
    /// Structured detail whose shape depends on the code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

impl<C: Code> Error<C> {
    pub fn new(code: C, message: impl Into<String>) -> Self {
        Self {
            code,
            fault: code.fault(),
            message: message.into(),
            detail: None,
        }
    }

    #[must_use]
    pub fn with_detail(mut self, detail: impl Serialize) -> Self {
        self.detail = serde_json::to_value(detail).ok();
        self
    }

    /// The HTTP status of the error; 500 for a code that is not a response
    /// by itself.
    pub fn status(&self) -> u16 {
        self.code.http_status().unwrap_or(500)
    }
}

impl<C: Code> fmt::Display for Error<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl<C: Code> std::error::Error for Error<C> {}

/// Checks a code table: unique, `<area>.<reason>` of lowercase ASCII and
/// `_`, and every code round-trips as text and JSON. A product's tests call
/// it on its table (Hub tests, generalised).
pub fn check_table<C: Code + Serialize + for<'de> Deserialize<'de>>() -> Result<usize, String> {
    let mut seen = std::collections::HashSet::new();
    for code in C::all() {
        let text = code.as_str();
        if !seen.insert(text) {
            return Err(format!("{text} appears twice"));
        }
        let (area, reason) = text
            .split_once('.')
            .ok_or_else(|| format!("{text} is not area.reason"))?;
        for part in [area, reason] {
            if part.is_empty() || !part.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
                return Err(format!("{text} is not well formed"));
            }
        }
        if C::parse(text) != Some(*code) {
            return Err(format!("{text} does not parse back"));
        }
        let json = serde_json::to_string(code).map_err(|e| e.to_string())?;
        if json != format!("\"{text}\"") {
            return Err(format!("{text} serialises as {json}"));
        }
        let back: C = serde_json::from_str(&json).map_err(|e| e.to_string())?;
        if back != *code {
            return Err(format!("{text} does not deserialise back"));
        }
    }
    Ok(seen.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    codes! {
        /// A table for the tests.
        pub enum TestCode {
            RequestInvalid => "request.invalid", Some(400), Caller;
            ArtifactInvalid => "artifact.invalid", Some(400), Publisher;
            StoreFencedOut => "store.fenced_out", None, Registry;
            ProxyUpstreamUnreachable => "proxy.upstream_unreachable", Some(502), Upstream;
        }
    }

    #[test]
    fn the_table_is_unique_and_well_formed() {
        assert_eq!(check_table::<TestCode>(), Ok(4));
    }

    #[test]
    fn status_and_fault_follow_the_table() {
        assert_eq!(TestCode::RequestInvalid.http_status(), Some(400));
        assert_eq!(TestCode::StoreFencedOut.http_status(), None);
        assert_eq!(TestCode::ArtifactInvalid.fault(), Fault::Publisher);
        assert_eq!(TestCode::ProxyUpstreamUnreachable.fault(), Fault::Upstream);
        assert_eq!("no.such_code".parse::<TestCode>(), Err(UnknownCode));
    }

    #[test]
    fn an_error_serialises_with_its_fault_in_snake_case() {
        let e = Error::new(TestCode::ArtifactInvalid, "the archive has no STUB.toml")
            .with_detail(serde_json::json!({"type_code": "stub.missing_manifest"}));
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["code"], "artifact.invalid");
        assert_eq!(v["fault"], "publisher");
        assert_eq!(v["detail"]["type_code"], "stub.missing_manifest");
        assert_eq!(serde_json::from_value::<Error<TestCode>>(v).unwrap(), e);
        let bare = serde_json::to_value(Error::new(TestCode::RequestInvalid, "x")).unwrap();
        assert!(bare.get("detail").is_none());
    }
}
