//! The cookies of authentications.
//!
//! An agent gets the cookie of the authentication that it's asked for, and the response comes back
//! with it, so a cookie mustn't be guessable: it's 16 random bytes, spelled out in hex.

use std::{
    fmt,
    fs::File,
    io::{self, Read},
    str,
};

/// The cookie of an authentication: 16 random bytes, as 32 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cookie([u8; 32]);

/// Prints `Cookie(..)`, without the digits, so that no log or panic message gives a cookie away.
impl fmt::Debug for Cookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Cookie(..)")
    }
}

/// Whether `digits` are the cookie's, as agents get them: all 32, byte for byte.
impl PartialEq<str> for Cookie {
    fn eq(&self, digits: &str) -> bool {
        self.0 == *digits.as_bytes()
    }
}

impl Cookie {
    /// A new cookie, of 16 bytes from `/dev/urandom`.
    ///
    /// Fails if `/dev/urandom` can't be opened or read.
    pub fn new() -> io::Result<Self> {
        Self::read_from(File::open("/dev/urandom")?)
    }

    /// The cookie, as agents get it.
    pub fn as_str(&self) -> &str {
        // Never the empty string: every cookie is made by `read_from`, which takes each of its
        // bytes from `HEX_DIGITS`, all ASCII, so they're valid UTF-8.
        str::from_utf8(&self.0).unwrap_or_default()
    }

    /// Same as [`Cookie::new`], from the first 16 bytes that `random` reads.
    ///
    /// Fails with `UnexpectedEof` if `random` ends before them.
    fn read_from<R>(mut random: R) -> io::Result<Self>
    where
        R: Read,
    {
        let mut bytes = [0; 16];
        random.read_exact(&mut bytes)?;
        let mut digits = [0; 32];
        let (pairs, _) = digits.as_chunks_mut::<2>();
        for (pair, byte) in pairs.iter_mut().zip(bytes) {
            *pair = [
                HEX_DIGITS[usize::from(byte >> 4)],
                HEX_DIGITS[usize::from(byte & 0xf)],
            ];
        }

        Ok(Self(digits))
    }
}

/// The lowercase hex digits, each at the index of its value.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn a_cookie_is_32_hex_digits() {
        let cookie = Cookie::new().unwrap();

        assert_eq!(cookie.as_str().len(), 32);
        assert!(
            cookie
                .as_str()
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        );
    }

    #[test]
    fn cookies_differ() {
        let cookies: Vec<Cookie> = (0..1000).map(|_| Cookie::new().unwrap()).collect();
        let distinct: HashSet<&str> = cookies.iter().map(Cookie::as_str).collect();

        assert_eq!(distinct.len(), cookies.len());
    }

    #[test]
    fn every_digit_appears_at_every_position() {
        // Fewer random bytes, fewer random bits per byte or a counter would leave some digit out
        // at some position. With all 128 bits, a digit misses a position in every cookie with odds
        // of (15/16)^1000, so this fails by chance with odds below 512 * (15/16)^1000 ~ 5e-26.
        let cookies: Vec<Cookie> = (0..1000).map(|_| Cookie::new().unwrap()).collect();

        for position in 0..32 {
            for &digit in HEX_DIGITS {
                assert!(
                    cookies
                        .iter()
                        .any(|cookie| cookie.as_str().as_bytes()[position] == digit),
                    "{} never at {position}",
                    char::from(digit),
                );
            }
        }
    }

    #[test]
    fn a_cookie_is_its_random_bytes_in_hex() {
        // Each digit, as the high and as the low one of a byte.
        let random = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];

        assert_eq!(
            Cookie::read_from(random.as_slice()).unwrap().as_str(),
            "0123456789abcdeffedcba9876543210"
        );
    }

    #[test]
    fn a_cookie_equals_its_own_digits_alone() {
        let cookie = Cookie::read_from([0xab; 16].as_slice()).unwrap();
        let digits = cookie.as_str();

        assert!(cookie == *digits);
        // Not a prefix of them, nor more than them, nor them in uppercase.
        let others = [
            "",
            &digits[..31],
            &format!("{digits}a"),
            &digits.to_uppercase(),
        ];
        for other in others {
            assert!(cookie != *other, "{other}");
        }
    }

    #[test]
    fn too_few_random_bytes_are_an_error() {
        let error = Cookie::read_from([0; 15].as_slice()).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn debug_hides_the_cookie() {
        let cookie = Cookie::new().unwrap();

        assert_eq!(format!("{cookie:?}"), "Cookie(..)");
    }
}
