//! The sending half of HPKE (RFC 9180), which Encrypted Client Hello needs and
//! the ring provider lacks: X25519, HKDF-SHA256 and AES-128-GCM.

use ring::{
    aead, agreement, hmac,
    rand::{SecureRandom, SystemRandom},
};
use rustls::{
    Error,
    crypto::hpke::{
        EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
    },
    internal::msgs::{
        enums::{HpkeAead, HpkeKdf, HpkeKem},
        handshake::HpkeSymmetricCipherSuite,
    },
};

const KEM_ID: [u8; 5] = *b"KEM\x00\x20";
const SUITE_ID: [u8; 10] = *b"HPKE\x00\x20\x00\x01\x00\x01";

#[derive(Debug)]
pub struct Sender;

pub static SENDER: Sender = Sender;

fn failed<E>(_: E) -> Error {
    Error::General("HPKE failed".into())
}

fn extract(suite: &[u8], salt: &[u8], label: &str, input: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let data = [b"HPKE-v1", suite, label.as_bytes(), input].concat();
    hmac::sign(&key, &data).as_ref().try_into().expect("SHA-256 gives 32 bytes")
}

/// `N` is at most 32: one block of HKDF-Expand.
fn expand<const N: usize>(suite: &[u8], secret: &[u8; 32], label: &str, info: &[u8]) -> [u8; N] {
    const { assert!(N <= 32) };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let data = [&(N as u16).to_be_bytes(), b"HPKE-v1".as_slice(), suite, label.as_bytes(), info, &[1]].concat();
    hmac::sign(&key, &data).as_ref()[..N].try_into().expect("the length was asked for")
}

fn shared_secret(dh: &[u8], enc: &[u8], public: &[u8]) -> [u8; 32] {
    let secret = extract(&KEM_ID, b"", "eae_prk", dh);
    expand(&KEM_ID, &secret, "shared_secret", &[enc, public].concat())
}

/// The key and first nonce of base mode.
fn schedule(shared: &[u8; 32], info: &[u8]) -> ([u8; 16], [u8; 12]) {
    let psk_id = extract(&SUITE_ID, b"", "psk_id_hash", b"");
    let info = extract(&SUITE_ID, b"", "info_hash", info);
    let context = [&[0], &psk_id[..], &info[..]].concat();
    let secret = extract(&SUITE_ID, shared, "secret", b"");
    (expand(&SUITE_ID, &secret, "key", &context), expand(&SUITE_ID, &secret, "base_nonce", &context))
}

struct Sealer {
    key: aead::LessSafeKey,
    nonce: [u8; 12],
    count: u64,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer")
    }
}

impl Sealer {
    fn new((key, nonce): ([u8; 16], [u8; 12])) -> Result<Self, Error> {
        let key = aead::UnboundKey::new(&aead::AES_128_GCM, &key).map_err(failed)?;
        Ok(Self { key: aead::LessSafeKey::new(key), nonce, count: 0 })
    }
}

impl HpkeSealer for Sealer {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut nonce = self.nonce;
        for (n, c) in nonce[4..].iter_mut().zip(self.count.to_be_bytes()) {
            *n ^= c;
        }
        self.count = self.count.checked_add(1).ok_or_else(|| failed(()))?;
        let mut data = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(aad), &mut data)
            .map_err(failed)?;
        Ok(data)
    }
}

impl Hpke for Sender {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        public: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), Error> {
        let (enc, mut sealer) = self.setup_sealer(info, public)?;
        Ok((enc, sealer.seal(aad, plaintext)?))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        public: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), Error> {
        let random: &dyn SecureRandom = &SystemRandom::new();
        let own = agreement::EphemeralPrivateKey::generate(&agreement::X25519, random).map_err(failed)?;
        let enc = own.compute_public_key().map_err(failed)?.as_ref().to_vec();
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, &public.0);
        let shared = agreement::agree_ephemeral(own, &peer, |dh| shared_secret(dh, &enc, &public.0)).map_err(failed)?;
        Ok((EncapsulatedSecret(enc), Box::new(Sealer::new(schedule(&shared, info))?)))
    }

    fn open(
        &self,
        _: &EncapsulatedSecret,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &HpkePrivateKey,
    ) -> Result<Vec<u8>, Error> {
        Err(failed(()))
    }

    fn setup_opener(
        &self,
        _: &EncapsulatedSecret,
        _: &[u8],
        _: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener + 'static>, Error> {
        Err(failed(()))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        Err(failed(()))
    }

    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: HpkeKem::DHKEM_X25519_HKDF_SHA256,
            sym: HpkeSymmetricCipherSuite { kdf_id: HpkeKdf::HKDF_SHA256, aead_id: HpkeAead::AES_128_GCM },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 9180, appendix A.1.1.
    #[test]
    fn the_key_schedule_matches_the_rfc() {
        let shared = hex("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc").try_into().unwrap();
        let (key, nonce) = schedule(&shared, &hex("4f6465206f6e2061204772656369616e2055726e"));
        assert_eq!(key.as_slice(), hex("4531685d41d65f03dc48f6b8302c05b0"));
        assert_eq!(nonce.as_slice(), hex("56d890e5accaaf011cff4b7d"));
    }
}
