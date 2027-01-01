//! Enables base64'd output anywhere you might use a `Display` implementation, like a format string.
//!
//! ```
//! use base64::{display::Base64Display, engine::general_purpose::STANDARD};
//!
//! let data = vec![0x0, 0x1, 0x2, 0x3];
//! let wrapper = Base64Display::new(&data, &STANDARD);
//!
//! assert_eq!("base64: AAECAw==", format!("base64: {}", wrapper));
//! ```

use super::chunked_encoder::ChunkedEncoder;
use crate::encode::encoded_len;
use crate::engine::{Config as _, Engine};
use core::fmt::{Alignment, Display, Formatter};
use core::{fmt, str};

/// A convenience wrapper for base64'ing bytes into a format string without heap allocation.
pub struct Base64Display<'a, 'e, E: Engine> {
    bytes: &'a [u8],
    encoded_len: usize,
    chunked_encoder: ChunkedEncoder<'e, E>,
}

impl<'a, 'e, E: Engine> Base64Display<'a, 'e, E> {
    /// Create a `Base64Display` with the provided engine.
    pub fn new(bytes: &'a [u8], engine: &'e E) -> Base64Display<'a, 'e, E> {
        Base64Display {
            bytes,
            // `bytes` is already in memory, so its encoded length always
            // fits in a `usize`.
            encoded_len: encoded_len(bytes.len(), engine.config().encode_padding())
                .unwrap_or(usize::MAX),
            chunked_encoder: ChunkedEncoder::new(engine),
        }
    }
}

impl<'a, 'e, E: Engine> Display for Base64Display<'a, 'e, E> {
    fn fmt(&self, formatter: &mut Formatter) -> Result<(), fmt::Error> {
        // Honor the width, fill, alignment, and precision from the format
        // specifier, as `str`'s `Display` implementation does. Precision
        // truncates the encoded output; width pads it with the fill
        // character. The encoded output is ASCII, so byte and character
        // counts coincide.
        let content_len = match formatter.precision() {
            Some(precision) => self.encoded_len.min(precision),
            None => self.encoded_len,
        };
        let padding = formatter.width().unwrap_or(0).saturating_sub(content_len);
        let (left_padding, right_padding) = match formatter.align() {
            Some(Alignment::Right) => (padding, 0),
            Some(Alignment::Center) => (padding / 2, padding - padding / 2),
            // Left is the default alignment for strings.
            _ => (0, padding),
        };

        write_fill(formatter, left_padding)?;
        let mut sink = FormatterSink {
            f: formatter,
            remaining: content_len,
        };
        self.chunked_encoder.encode(self.bytes, &mut sink)?;
        write_fill(formatter, right_padding)
    }
}

fn write_fill(formatter: &mut Formatter, count: usize) -> Result<(), fmt::Error> {
    let fill = formatter.fill();
    let mut buf = [0_u8; 4];
    let fill_str = fill.encode_utf8(&mut buf);
    for _ in 0..count {
        formatter.write_str(fill_str)?;
    }
    Ok(())
}

struct FormatterSink<'a, 'b: 'a> {
    f: &'a mut Formatter<'b>,
    /// Maximum number of encoded bytes left to write (from precision).
    remaining: usize,
}

impl<'a, 'b: 'a> super::chunked_encoder::Sink for FormatterSink<'a, 'b> {
    type Error = fmt::Error;

    fn write_encoded_bytes(&mut self, encoded: &[u8]) -> Result<(), Self::Error> {
        let encoded = &encoded[..encoded.len().min(self.remaining)];
        self.remaining -= encoded.len();
        // Avoid unsafe. If max performance is needed, write your own display wrapper that uses
        // unsafe here to gain about 10-15%.
        self.f
            .write_str(str::from_utf8(encoded).expect("base64 data was not utf8"))
    }
}

#[cfg(test)]
mod tests {
    use super::super::chunked_encoder::tests::{
        chunked_encode_matches_normal_encode_random, SinkTestHelper,
    };
    use super::*;
    use crate::engine::general_purpose::STANDARD;

    #[test]
    fn basic_display() {
        assert_eq!(
            "~$Zm9vYmFy#*",
            format!("~${}#*", Base64Display::new(b"foobar", &STANDARD))
        );
        assert_eq!(
            "~$Zm9vYmFyZg==#*",
            format!("~${}#*", Base64Display::new(b"foobarf", &STANDARD))
        );
    }

    #[test]
    fn display_honors_width_fill_and_alignment() {
        let wrapper = Base64Display::new(b"foobar", &STANDARD);
        assert_eq!("    Zm9vYmFy", format!("{wrapper:>12}"));
        assert_eq!("Zm9vYmFy    ", format!("{wrapper:<12}"));
        assert_eq!("Zm9vYmFy    ", format!("{wrapper:12}"));
        assert_eq!("  Zm9vYmFy  ", format!("{wrapper:^12}"));
        assert_eq!("***Zm9vYmFy", format!("{wrapper:*>11}"));
        // Width smaller than the encoded output does not truncate it.
        assert_eq!("Zm9vYmFy", format!("{wrapper:>4}"));
    }

    #[test]
    fn display_honors_precision() {
        let wrapper = Base64Display::new(b"foobar", &STANDARD);
        assert_eq!("Zm9v", format!("{wrapper:.4}"));
        assert_eq!("", format!("{wrapper:.0}"));
        assert_eq!("Zm9vYmFy", format!("{wrapper:.100}"));
        // Precision truncates first, then width pads the truncated output.
        assert_eq!("    Zm9v", format!("{wrapper:>8.4}"));
        assert_eq!("Zm9v    ", format!("{wrapper:<8.4}"));
    }

    #[test]
    fn display_encode_matches_normal_encode() {
        let helper = DisplaySinkTestHelper;
        chunked_encode_matches_normal_encode_random(&helper);
    }

    struct DisplaySinkTestHelper;

    impl SinkTestHelper for DisplaySinkTestHelper {
        fn encode_to_string<E: Engine>(&self, engine: &E, bytes: &[u8]) -> String {
            format!("{}", Base64Display::new(bytes, engine))
        }
    }
}
