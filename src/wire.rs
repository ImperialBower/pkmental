//! Byte encoding for the protocol schema: how an [`EventPayload`] becomes the
//! opaque `Vec<u8>` a [`SignedEvent`] signs and a [`Coordinator`] transports.
//!
//! [`SignedEvent`] deliberately carries its payload as raw bytes so the envelope
//! (sign, hash, chain) stays independent of the crypto scheme. Something has to
//! bridge the typed [`EventPayload`] to those bytes, and that is [`Wire`].
//!
//! # Why a local trait instead of `serde` or `CanonicalSerialize`
//!
//! The payload mixes three families of types: plain integers, `arkworks` curve
//! points and field elements, and `pkcore`'s [`Card`](pkcore::card::Card). No
//! single existing derive covers all three. More importantly, [`Wire`] is
//! required on the *associated types* of a [`CardCrypto`](crate::CardCrypto)
//! backend rather than on the trait itself, so serialization stays **opt-in**: a
//! backend that never travels over a log (a test double, say) is not forced to
//! implement it, and adding it broke nothing that already existed.
//!
//! # Format
//!
//! Little-endian, no padding, no self-description. Enums lead with a one-byte
//! tag; sequences lead with a `u64` length; curve points and scalars use
//! `arkworks`' canonical *compressed* encoding (32 bytes each on Pallas).
//! Decoding is strict — a short buffer, an unknown tag, a non-canonical point,
//! or even one unexpected trailing byte is an error, never a silent success.
//!
//! [`EventPayload`]: crate::EventPayload
//! [`SignedEvent`]: crate::SignedEvent
//! [`Coordinator`]: crate::Coordinator

use ark_pallas::{Fr, Projective};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

/// Errors raised while decoding a byte payload.
///
/// Every variant names what went wrong precisely enough to attribute a
/// malformed event to the peer that published it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    /// The buffer ended before the value did.
    #[error("unexpected end of input: needed {needed} more byte(s)")]
    UnexpectedEof {
        /// How many further bytes the decoder required.
        needed: usize,
    },
    /// The bytes were present but did not decode to a valid value (a
    /// non-canonical curve point, an out-of-range scalar, an unknown card).
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// An enum tag byte that this version does not know.
    #[error("unknown tag {tag} for {kind}")]
    UnknownTag {
        /// The enum being decoded.
        kind: &'static str,
        /// The tag byte that was not recognised.
        tag: u8,
    },
    /// A complete value decoded, but bytes remained. Treated as an error so a
    /// peer cannot smuggle unsigned-for data past a payload that "looks" valid.
    #[error("{0} trailing byte(s) after a complete value")]
    TrailingBytes(usize),
}

/// A value that can be written to, and read back from, the protocol byte format.
///
/// Implementations must round-trip exactly: `read(write(v)) == v`.
///
/// # Examples
/// ```
/// use pkmental::wire::Wire;
///
/// let mut bytes = Vec::new();
/// 7u64.write(&mut bytes);
/// assert_eq!(bytes.len(), 8);
///
/// let mut cursor = bytes.as_slice();
/// assert_eq!(u64::read(&mut cursor), Ok(7));
/// assert!(cursor.is_empty(), "read consumes exactly its own bytes");
/// ```
pub trait Wire: Sized {
    /// Append this value's encoding to `out`.
    fn write(&self, out: &mut Vec<u8>);

    /// Decode one value, advancing `input` past exactly the bytes consumed.
    ///
    /// # Errors
    /// Returns [`WireError`] if the input is too short or does not describe a
    /// valid value.
    fn read(input: &mut &[u8]) -> Result<Self, WireError>;
}

/// Split `n` bytes off the front of `input`, advancing it.
fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], WireError> {
    if input.len() < n {
        return Err(WireError::UnexpectedEof {
            needed: n - input.len(),
        });
    }
    let (head, tail) = input.split_at(n);
    *input = tail;
    Ok(head)
}

impl Wire for u8 {
    fn write(&self, out: &mut Vec<u8>) {
        out.push(*self);
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        Ok(take(input, 1)?[0])
    }
}

impl Wire for u64 {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        let bytes = take(input, 8)?;
        // `take` returned exactly 8 bytes, so the conversion cannot fail.
        let array: [u8; 8] = bytes
            .try_into()
            .map_err(|_| WireError::Malformed("u64 length"))?;
        Ok(Self::from_le_bytes(array))
    }
}

impl Wire for u32 {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        let bytes = take(input, 4)?;
        // `take` returned exactly 4 bytes, so the conversion cannot fail.
        let array: [u8; 4] = bytes
            .try_into()
            .map_err(|_| WireError::Malformed("u32 length"))?;
        Ok(Self::from_le_bytes(array))
    }
}

impl Wire for usize {
    fn write(&self, out: &mut Vec<u8>) {
        (*self as u64).write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        let raw = u64::read(input)?;
        Self::try_from(raw).map_err(|_| WireError::Malformed("usize out of range"))
    }
}

impl Wire for () {
    fn write(&self, _out: &mut Vec<u8>) {}

    fn read(_input: &mut &[u8]) -> Result<Self, WireError> {
        Ok(())
    }
}

impl<T: Wire> Wire for Vec<T> {
    fn write(&self, out: &mut Vec<u8>) {
        self.len().write(out);
        for item in self {
            item.write(out);
        }
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        let len = usize::read(input)?;
        // Do NOT pre-allocate `len` here: it is attacker-controlled, and a
        // forged length would let a tiny payload request a huge allocation.
        // Growing as we decode bounds the allocation by the real input size.
        let mut items = Self::new();
        for _ in 0..len {
            items.push(T::read(input)?);
        }
        Ok(items)
    }
}

impl Wire for Projective {
    fn write(&self, out: &mut Vec<u8>) {
        // Serializing into a `Vec` cannot fail: it never runs out of space.
        #[allow(clippy::expect_used)]
        self.serialize_compressed(&mut *out)
            .expect("Pallas point serialization into a Vec is infallible");
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        // `&mut &[u8]` implements `Read` by advancing the slice, so arkworks
        // consumes exactly this point's bytes and leaves the cursor correct.
        Self::deserialize_compressed(&mut *input).map_err(|_| WireError::Malformed("Pallas point"))
    }
}

impl Wire for Fr {
    fn write(&self, out: &mut Vec<u8>) {
        // Serializing into a `Vec` cannot fail: it never runs out of space.
        #[allow(clippy::expect_used)]
        self.serialize_compressed(&mut *out)
            .expect("Pallas scalar serialization into a Vec is infallible");
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        Self::deserialize_compressed(&mut *input).map_err(|_| WireError::Malformed("Pallas scalar"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_std::UniformRand;

    /// Round-trip a value through the wire format and assert it survives.
    fn round_trip<T: Wire + PartialEq + core::fmt::Debug>(value: &T) {
        let mut bytes = Vec::new();
        value.write(&mut bytes);
        let mut cursor = bytes.as_slice();
        let back = T::read(&mut cursor).expect("decodes");
        assert_eq!(&back, value);
        assert!(cursor.is_empty(), "decoding consumed every byte");
    }

    #[test]
    fn u8_round_trips() {
        round_trip(&0u8);
        round_trip(&255u8);
    }

    #[test]
    fn u32_round_trips() {
        round_trip(&0u32);
        round_trip(&u32::MAX);
    }

    #[test]
    fn u64_round_trips() {
        round_trip(&0u64);
        round_trip(&u64::MAX);
    }

    #[test]
    fn unit_round_trips_and_writes_nothing() {
        let mut bytes = Vec::new();
        ().write(&mut bytes);
        assert_eq!(bytes, [] as [u8; 0]);
        round_trip(&());
    }

    #[test]
    fn vec_round_trips() {
        round_trip(&vec![1u8, 2, 3]);
        round_trip(&Vec::<u64>::new());
    }

    #[test]
    fn point_and_scalar_round_trip() {
        let mut rng = ark_std::test_rng();
        round_trip(&Projective::rand(&mut rng));
        round_trip(&Fr::rand(&mut rng));
    }

    #[test]
    fn truncated_input_is_rejected() {
        let mut bytes = Vec::new();
        42u64.write(&mut bytes);
        bytes.truncate(3);
        let mut cursor = bytes.as_slice();
        assert_eq!(
            u64::read(&mut cursor),
            Err(WireError::UnexpectedEof { needed: 5 })
        );
    }

    #[test]
    fn forged_vec_length_does_not_over_allocate() {
        // A 4-byte payload claiming to hold u64::MAX elements must fail with an
        // EOF, not attempt a huge allocation.
        let mut bytes = Vec::new();
        u64::MAX.write(&mut bytes);
        let mut cursor = bytes.as_slice();
        assert!(matches!(
            Vec::<u8>::read(&mut cursor),
            Err(WireError::UnexpectedEof { .. })
        ));
    }
}
