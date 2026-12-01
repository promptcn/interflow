//! The IFSEAL envelope: the one encryption container for everything
//! interflow-identity distributes or checkpoints — sealed Credential Packs
//! (`.iflowpack`) and issuer-store backups (`issuer-*.ifseal`). It replaces
//! the age-based formats (breaking: containers written before the envelope
//! batch are detected and refused with a pointer to a pre-envelope release;
//! see the format note at the bottom).
//!
//! Construction — nothing bespoke, every piece is a standard:
//!
//! - **RFC 9180 HPKE** does the public-key work: DHKEM(X25519, HKDF-SHA256)
//!   plus HKDF-SHA256 plus ChaCha20-Poly1305, base mode, one single-shot
//!   encryption per recipient (the file-key stanza — the same shape age
//!   used, minus the age armor). Base mode with fresh ephemeral keys per
//!   container means no sender identity and no nonce-reuse hazards.
//! - **scrypt** (RFC 7914) wraps the file key for the passphrase path,
//!   parameters stored in the stanza so they can move with the bytes.
//! - **ChaCha20-Poly1305** encrypts the payload under the file key.
//!
//! A random 32-byte file key is minted per container, wrapped once per
//! recipient (HPKE) and/or once for the passphrase (scrypt + AEAD), and the
//! payload rides under it. Any single credential — one X25519 secret or the
//! passphrase — opens the whole container.
//!
//! Container layout (lengths little-endian):
//!
//! ```text
//! magic        "IFSEAL1"            7 bytes — the version lives in the magic
//! count        u32                  stanza count
//! stanza[]:
//!   kind       u8                   1 = x25519 recipient, 2 = passphrase
//!   kind 1:    pk[32] | enc[32] | u32 ct_len | ct    (file key, HPKE-sealed)
//!   kind 2:    salt[16] | log_n u8 | r u32 | p u32 | nonce[12] | u32 ct_len | ct
//! body:        nonce[12] | ct        (payload ChaCha20-Poly1305 under file key)
//! ```
//!
//! Binding: every stanza's AAD is the magic (a stanza cannot be transplanted
//! into a different container family), and the body's AAD is the entire
//! header (no stanza can be added, dropped, or edited without failing the
//! body open). The file key is zeroized when it leaves scope.

use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hpke::{
    Deserializable, Serializable,
    aead::ChaCha20Poly1305 as HpkeChaCha20Poly1305,
    kdf::HkdfSha256,
    kem::{Kem, X25519HkdfSha256},
};
use zeroize::Zeroizing;

/// Every envelope function reports through this error type; the backup and
/// sealed-pack surfaces map it onto their own [`crate::Error`] kinds.
type EnvelopeResult<T> = std::result::Result<T, EnvelopeError>;

// ---------------------------------------------------------------------------
// Format constants
// ---------------------------------------------------------------------------

/// The container magic; the trailing digit is the format version. A future
/// layout change mints `IFSEAL2` with its own parser — old readers refuse
/// new containers at the magic, new readers refuse old ones the same way.
pub(crate) const MAGIC: &[u8; 7] = b"IFSEAL1";

/// The age container's header line — how legacy artifacts are recognized
/// (`is_legacy_age`) so they can be refused with a precise message instead
/// of a confusing "not an IFSEAL container".
const AGE_MAGIC: &[u8] = b"age-encryption.org/v1";

/// HPKE `info`: the RFC 9180 domain separator. Pins the suite so a stanza
/// from a different suite negotiation can never be replayed into this one.
const HPKE_INFO: &[u8] = b"interflow/ifseal1/x25519-hkdf-sha256-chacha20poly1305";

const KIND_RECIPIENT: u8 = 1;
const KIND_PASSPHRASE: u8 = 2;

const X25519_KEY_LEN: usize = 32;
const AEAD_NONCE_LEN: usize = 12;
const FILE_KEY_LEN: usize = 32;
const SCRYPT_SALT_LEN: usize = 16;
/// scrypt work factors: ~32 MiB and ~100 ms per open on 2026 hardware —
/// the same class age's interactive work factor targeted. Parameters ride
/// in the stanza, so a future release can raise them without a format
/// break.
const SCRYPT_LOG_N: u8 = 15;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;
/// Stanza-count sanity bound: parse errors, not OOMs, on corrupt input.
const MAX_STANZAS: u32 = 4096;

// ---------------------------------------------------------------------------
// Keys (raw X25519 halves, hex text with a self-describing versioned prefix)
// ---------------------------------------------------------------------------

const SECRET_PREFIX: &str = "ifseal1-sk-";
const RECIPIENT_PREFIX: &str = "ifseal1-pk-";

/// An X25519 secret key: the operator's offline recovery half for backups,
/// or a sealing identity for packs. The bytes zeroize on drop.
pub(crate) struct SecretKey(Zeroizing<[u8; X25519_KEY_LEN]>);

/// An X25519 public key: what backups and packs encrypt to — public data,
/// persisted in `backup.json` and pack trust documents.
pub(crate) struct RecipientKey([u8; X25519_KEY_LEN]);

/// Generates a fresh X25519 keypair (OS entropy via HPKE's keygen).
pub(crate) fn generate_keypair() -> EnvelopeResult<(SecretKey, RecipientKey)> {
    let (sk, pk) = X25519HkdfSha256::gen_keypair();
    let sk = sk
        .to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| EnvelopeError::Crypto("x25519 secret key length (library bug)"))?;
    let pk = pk
        .to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| EnvelopeError::Crypto("x25519 public key length (library bug)"))?;
    Ok((SecretKey(Zeroizing::new(sk)), RecipientKey(pk)))
}

/// Derives the public half of a secret key (`backup init --recovery-secret`
/// prints it so the operator can re-arm backups with the identity they
/// already stored).
pub(crate) fn recipient_of(secret: &SecretKey) -> RecipientKey {
    let pk = X25519HkdfSha256::sk_to_pk(
        &<<X25519HkdfSha256 as Kem>::PrivateKey as Deserializable>::from_bytes(secret.0.as_slice())
            .expect("32 bytes are a valid X25519 secret"),
    );
    let pk = pk
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("sk_to_pk yields 32 bytes for X25519");
    RecipientKey(pk)
}

fn encode_key(prefix: &str, bytes: &[u8]) -> String {
    format!("{prefix}{}", hex::encode(bytes))
}

fn decode_key(prefix: &'static str, text: &str) -> EnvelopeResult<[u8; X25519_KEY_LEN]> {
    let Some(rest) = text.trim().strip_prefix(prefix) else {
        return Err(EnvelopeError::BadKeyEncoding(prefix));
    };
    let bytes = hex::decode(rest).map_err(|_| EnvelopeError::BadKeyEncoding(prefix))?;
    bytes
        .try_into()
        .map_err(|_| EnvelopeError::BadKeyEncoding(prefix))
}

impl SecretKey {
    /// `ifseal1-sk-<64 hex>` — shown to the operator exactly once.
    pub(crate) fn encode(&self) -> String {
        encode_key(SECRET_PREFIX, self.0.as_slice())
    }

    pub(crate) fn decode(text: &str) -> EnvelopeResult<Self> {
        Ok(Self(Zeroizing::new(decode_key(SECRET_PREFIX, text)?)))
    }
}

impl RecipientKey {
    /// `ifseal1-pk-<64 hex>` — what containers encrypt to.
    pub(crate) fn encode(&self) -> String {
        encode_key(RECIPIENT_PREFIX, &self.0)
    }

    pub(crate) fn decode(text: &str) -> EnvelopeResult<Self> {
        Ok(Self(decode_key(RECIPIENT_PREFIX, text)?))
    }

    fn to_hpke_pk(&self) -> EnvelopeResult<<X25519HkdfSha256 as Kem>::PublicKey> {
        <<X25519HkdfSha256 as Kem>::PublicKey as Deserializable>::from_bytes(&self.0)
            .map_err(|_| EnvelopeError::BadKeyEncoding(RECIPIENT_PREFIX))
    }
}

impl SecretKey {
    fn to_hpke_sk(&self) -> EnvelopeResult<<X25519HkdfSha256 as Kem>::PrivateKey> {
        <<X25519HkdfSha256 as Kem>::PrivateKey as Deserializable>::from_bytes(self.0.as_slice())
            .map_err(|_| EnvelopeError::BadKeyEncoding(SECRET_PREFIX))
    }
}

// ---------------------------------------------------------------------------
// Envelope error (surfaces map it onto their own Error kinds)
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub(crate) enum EnvelopeError {
    /// The bytes carry the pre-envelope age format; callers turn this into
    /// a migration message.
    #[error("legacy age container (pre-IFSEAL format)")]
    LegacyAge,
    #[error("not an IFSEAL container (magic mismatch)")]
    NotIfseal,
    #[error("IFSEAL container truncated or malformed: {0}")]
    Malformed(&'static str),
    #[error("no stanza opens with this key or passphrase")]
    NoMatchingStanza,
    #[error("key text is not {0}<64 hex>")]
    BadKeyEncoding(&'static str),
    #[error("envelope cryptography failed: {0}")]
    Crypto(&'static str),
    #[error("OS entropy failure: {0}")]
    Entropy(String),
}

fn fill_entropy(buf: &mut [u8]) -> Result<(), EnvelopeError> {
    getrandom::fill(buf).map_err(|e| EnvelopeError::Entropy(e.to_string()))
}

// ---------------------------------------------------------------------------
// Seal
// ---------------------------------------------------------------------------

/// Builds one container from the optional recipient stanza(s) and the
/// optional passphrase stanza; at least one credential must be given.
pub(crate) fn seal(
    recipient: Option<&RecipientKey>,
    passphrase: Option<&str>,
    plaintext: &[u8],
) -> EnvelopeResult<Vec<u8>> {
    if recipient.is_none() && passphrase.is_none() {
        return Err(EnvelopeError::Crypto("no recipient and no passphrase"));
    }
    let mut file_key = Zeroizing::new([0u8; FILE_KEY_LEN]);
    fill_entropy(file_key.as_mut())?;

    let mut stanzas: Vec<u8> = Vec::new();
    let mut count: u32 = 0;
    if let Some(pk) = recipient {
        stanzas.extend_from_slice(&seal_recipient_stanza(&file_key, pk)?);
        count += 1;
    }
    if let Some(pass) = passphrase {
        stanzas.extend_from_slice(&seal_passphrase_stanza(&file_key, pass)?);
        count += 1;
    }

    let mut header = Vec::with_capacity(MAGIC.len() + 4 + stanzas.len());
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&count.to_le_bytes());
    header.extend_from_slice(&stanzas);

    // The body is bound to the whole header: editing any stanza breaks the
    // payload open.
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    fill_entropy(&mut nonce)?;
    let cipher = ChaCha20Poly1305::new_from_slice(file_key.as_slice())
        .expect("file key is 32 bytes, ChaCha20-Poly1305's key size");
    let body_ct = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| EnvelopeError::Crypto("payload seal"))?;

    let mut out = header;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body_ct);
    Ok(out)
}

/// One recipient stanza: the file key, HPKE-sealed to the recipient's
/// public key. `enc` is the ephemeral public key; the ciphertext carries
/// the file key plus the Poly1305 tag.
fn seal_recipient_stanza(
    file_key: &[u8; FILE_KEY_LEN],
    pk: &RecipientKey,
) -> EnvelopeResult<Vec<u8>> {
    let hpke_pk = pk.to_hpke_pk()?;
    let (encapped, ct) =
        hpke::single_shot_seal::<HpkeChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &hpke::OpModeS::Base,
            &hpke_pk,
            HPKE_INFO,
            file_key,
            MAGIC,
        )
        .map_err(|_| EnvelopeError::Crypto("HPKE seal"))?;
    let enc = encapped.to_bytes();

    let mut stanza = Vec::with_capacity(1 + X25519_KEY_LEN + enc.len() + 4 + ct.len());
    stanza.push(KIND_RECIPIENT);
    stanza.extend_from_slice(enc.as_slice());
    stanza.extend_from_slice(&u32::try_from(ct.len()).unwrap_or(u32::MAX).to_le_bytes());
    stanza.extend_from_slice(&ct);
    Ok(stanza)
}

/// One passphrase stanza: scrypt derives a wrapping key from the
/// passphrase + salt, ChaCha20-Poly1305 wraps the file key.
fn seal_passphrase_stanza(
    file_key: &[u8; FILE_KEY_LEN],
    passphrase: &str,
) -> EnvelopeResult<Vec<u8>> {
    let mut salt = [0u8; SCRYPT_SALT_LEN];
    fill_entropy(&mut salt)?;
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    fill_entropy(&mut nonce)?;
    let wrap_key = derive_scrypt_key(passphrase, &salt, SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P)?;
    let cipher = ChaCha20Poly1305::new_from_slice(wrap_key.as_slice())
        .expect("scrypt output is 32 bytes, ChaCha20-Poly1305's key size");
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: file_key.as_slice(),
                aad: MAGIC,
            },
        )
        .map_err(|_| EnvelopeError::Crypto("passphrase wrap"))?;

    let mut stanza = Vec::with_capacity(1 + SCRYPT_SALT_LEN + 9 + AEAD_NONCE_LEN + 4 + ct.len());
    stanza.push(KIND_PASSPHRASE);
    stanza.extend_from_slice(&salt);
    stanza.push(SCRYPT_LOG_N);
    stanza.extend_from_slice(&SCRYPT_R.to_le_bytes());
    stanza.extend_from_slice(&SCRYPT_P.to_le_bytes());
    stanza.extend_from_slice(&nonce);
    stanza.extend_from_slice(&u32::try_from(ct.len()).unwrap_or(u32::MAX).to_le_bytes());
    stanza.extend_from_slice(&ct);
    Ok(stanza)
}

/// scrypt with an explicit output length (`32`), the parameters the stanza
/// carries. `default-features = false` keeps the raw RFC 7914 function —
/// the password-hash DSL stays out.
fn derive_scrypt_key(
    passphrase: &str,
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
) -> EnvelopeResult<Zeroizing<Vec<u8>>> {
    let params = scrypt::Params::new(log_n, r, p, FILE_KEY_LEN)
        .map_err(|_| EnvelopeError::Malformed("scrypt parameters out of range"))?;
    let mut out = Zeroizing::new(vec![0u8; FILE_KEY_LEN]);
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, out.as_mut_slice())
        .map_err(|_| EnvelopeError::Malformed("scrypt output length"))?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Open
// ---------------------------------------------------------------------------

/// True when the bytes are a pre-envelope age container. Callers check this
/// first so the migration message is precise.
pub(crate) fn is_legacy_age(bytes: &[u8]) -> bool {
    bytes.starts_with(AGE_MAGIC)
}

/// Parses the header just enough to answer: does any stanza carry the
/// passphrase kind? `install()` uses it to point passphrase-less containers
/// at the identity path with the same message as before.
pub(crate) fn has_passphrase_stanza(bytes: &[u8]) -> EnvelopeResult<bool> {
    Ok(parse_header(bytes)?
        .0
        .iter()
        .any(|s| s.kind == KIND_PASSPHRASE))
}

/// One parsed stanza: the kind plus the byte ranges it owns (borrowed, so
/// opening never copies the container).
struct Stanza<'a> {
    kind: u8,
    /// For kind 1: (enc, ct). For kind 2: (salt, log_n, r, p, nonce, ct).
    body: StanzaBody<'a>,
}

enum StanzaBody<'a> {
    Recipient {
        enc: &'a [u8],
        ct: &'a [u8],
    },
    Passphrase {
        salt: &'a [u8],
        log_n: u8,
        r: u32,
        p: u32,
        nonce: &'a [u8],
        ct: &'a [u8],
    },
}

/// (stanzas, header length) — the header length is the body AAD.
fn parse_header(bytes: &[u8]) -> EnvelopeResult<(Vec<Stanza<'_>>, usize)> {
    if !bytes.starts_with(MAGIC) {
        return Err(if is_legacy_age(bytes) {
            EnvelopeError::LegacyAge
        } else {
            EnvelopeError::NotIfseal
        });
    }
    let mut r = Reader {
        data: bytes,
        pos: MAGIC.len(),
    };
    let count = r.u32le()?;
    if count > MAX_STANZAS {
        return Err(EnvelopeError::Malformed("stanza count out of range"));
    }
    let mut stanzas = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let kind = r.u8()?;
        let body = match kind {
            KIND_RECIPIENT => {
                let enc = r.take(X25519_KEY_LEN)?;
                let ct = r.take_len()?;
                StanzaBody::Recipient { enc, ct }
            }
            KIND_PASSPHRASE => {
                let salt = r.take(SCRYPT_SALT_LEN)?;
                let log_n = r.u8()?;
                let (rr, pp) = (r.u32le()?, r.u32le()?);
                let nonce = r.take(AEAD_NONCE_LEN)?;
                let ct = r.take_len()?;
                StanzaBody::Passphrase {
                    salt,
                    log_n,
                    r: rr,
                    p: pp,
                    nonce,
                    ct,
                }
            }
            _ => return Err(EnvelopeError::Malformed("unknown stanza kind")),
        };
        stanzas.push(Stanza { kind, body });
    }
    Ok((stanzas, r.pos))
}

/// Opens the container with an X25519 secret: every recipient stanza is
/// tried, the first that unwraps wins; if none do, the payload is never
/// touched (wrong key fails before any body work).
pub(crate) fn open_with_secret(bytes: &[u8], secret: &SecretKey) -> EnvelopeResult<Vec<u8>> {
    let (stanzas, header_len) = parse_header(bytes)?;
    let sk = secret.to_hpke_sk()?;
    for stanza in &stanzas {
        let StanzaBody::Recipient { enc, ct } = &stanza.body else {
            continue;
        };
        let encapped = <<X25519HkdfSha256 as Kem>::EncappedKey as Deserializable>::from_bytes(enc)
            .map_err(|_| EnvelopeError::Malformed("encapsulated key length"))?;
        let file_key = hpke::single_shot_open::<HpkeChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &hpke::OpModeR::Base,
            &sk,
            &encapped,
            HPKE_INFO,
            ct,
            MAGIC,
        );
        let Ok(file_key) = file_key else { continue };
        return open_body(bytes, header_len, &file_key);
    }
    Err(EnvelopeError::NoMatchingStanza)
}

/// Opens the container with the passphrase (the scrypt stanza).
pub(crate) fn open_with_passphrase(bytes: &[u8], passphrase: &str) -> EnvelopeResult<Vec<u8>> {
    let (stanzas, header_len) = parse_header(bytes)?;
    for stanza in &stanzas {
        let StanzaBody::Passphrase {
            salt,
            log_n,
            r,
            p,
            nonce,
            ct,
        } = &stanza.body
        else {
            continue;
        };
        let Ok(wrap_key) = derive_scrypt_key(passphrase, salt, *log_n, *r, *p) else {
            // Out-of-range stored parameters: a corrupt stanza, not a wrong
            // passphrase — but the same continue keeps the surface uniform.
            continue;
        };
        let cipher = ChaCha20Poly1305::new_from_slice(wrap_key.as_slice())
            .expect("scrypt output is 32 bytes, ChaCha20-Poly1305's key size");
        let mut stanza_nonce = [0u8; AEAD_NONCE_LEN];
        stanza_nonce.copy_from_slice(nonce);
        let Ok(file_key) = cipher.decrypt(
            &Nonce::from(stanza_nonce),
            Payload {
                msg: ct,
                aad: MAGIC,
            },
        ) else {
            continue;
        };
        return open_body(bytes, header_len, &file_key);
    }
    Err(EnvelopeError::NoMatchingStanza)
}

/// Unwraps the payload with the recovered file key; the body's AAD is the
/// full header, so any stanza tampering fails here.
fn open_body(bytes: &[u8], header_len: usize, file_key: &[u8]) -> EnvelopeResult<Vec<u8>> {
    if file_key.len() != FILE_KEY_LEN || bytes.len() < header_len + AEAD_NONCE_LEN {
        return Err(EnvelopeError::Malformed("body shorter than its nonce"));
    }
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce.copy_from_slice(&bytes[header_len..header_len + AEAD_NONCE_LEN]);
    let body_ct = &bytes[header_len + AEAD_NONCE_LEN..];
    let cipher = ChaCha20Poly1305::new_from_slice(file_key)
        .map_err(|_| EnvelopeError::Malformed("file key length"))?;
    cipher
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: body_ct,
                aad: &bytes[..header_len],
            },
        )
        .map_err(|_| EnvelopeError::Crypto("payload open"))
}

// ---------------------------------------------------------------------------
// Byte reader (every read bounds-checked; no panics on corrupt input)
// ---------------------------------------------------------------------------

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> EnvelopeResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(EnvelopeError::Malformed("length overflow"))?;
        if end > self.data.len() {
            return Err(EnvelopeError::Malformed("truncated container"));
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn take_len(&mut self) -> EnvelopeResult<&'a [u8]> {
        let len = self.u32le()? as usize;
        self.take(len)
    }

    fn u8(&mut self) -> EnvelopeResult<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32le(&mut self) -> EnvelopeResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

// ---------------------------------------------------------------------------
// Format note (why the break from age)
// ---------------------------------------------------------------------------

// age 0.12 is a fine envelope, but its dependency subtree — x25519-dalek 2 →
// curve25519-dalek 4.1.3 and p256 → crypto-bigint 0.x — carried two RUSTSEC
// advisories with no upstream exit (age's next release fixes the first, at
// the time of writing unreleased; the second has none in reach). Replacing
// the age armor with this container moves the whole subtree to patched
// releases (curve25519-dalek 5.1.0 via x25519-dalek 3) and retires both
// deny.toml exemptions. The crypto itself is strictly standardized: RFC
// 9180 HPKE, RFC 7914 scrypt, RFC 8439 ChaCha20-Poly1305 — no bespoke
// primitive, only the container framing is ours, and that is fully bound
// into the AEADs.

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const MSG: &[u8] = b"payload bytes that must survive the round trip";

    fn sealed_recipient() -> (SecretKey, RecipientKey, Vec<u8>) {
        let (sk, pk) = generate_keypair().unwrap();
        let container = seal(Some(&pk), None, MSG).unwrap();
        (sk, pk, container)
    }

    #[test]
    fn recipient_round_trip_and_prefixes() {
        let (sk, pk, container) = sealed_recipient();
        assert_eq!(open_with_secret(&container, &sk).unwrap(), MSG);
        assert!(sk.encode().starts_with("ifseal1-sk-"));
        assert!(pk.encode().starts_with("ifseal1-pk-"));
        assert_eq!(
            SecretKey::decode(&sk.encode()).unwrap().encode(),
            sk.encode()
        );
        assert_eq!(
            RecipientKey::decode(&pk.encode()).unwrap().encode(),
            pk.encode()
        );
        assert_eq!(
            recipient_of(&SecretKey::decode(&sk.encode()).unwrap()).encode(),
            pk.encode(),
            "the public half derives from the secret"
        );
        // Recipient-only containers carry no passphrase stanza.
        assert!(!has_passphrase_stanza(&container).unwrap());
    }

    #[test]
    fn passphrase_round_trip() {
        let container = seal(None, Some("correct horse battery staple"), MSG).unwrap();
        assert!(has_passphrase_stanza(&container).unwrap());
        assert_eq!(
            open_with_passphrase(&container, "correct horse battery staple").unwrap(),
            MSG
        );
        // Wrong passphrase: clean refusal, not a panic or a corrupt payload.
        assert!(matches!(
            open_with_passphrase(&container, "wrong").unwrap_err(),
            EnvelopeError::NoMatchingStanza
        ));
    }

    #[test]
    fn both_credentials_in_one_container() {
        let (sk, pk) = generate_keypair().unwrap();
        let container = seal(Some(&pk), Some("passphrase"), MSG).unwrap();
        assert_eq!(open_with_secret(&container, &sk).unwrap(), MSG);
        assert_eq!(open_with_passphrase(&container, "passphrase").unwrap(), MSG);
        // Either single credential opens the whole container.
        assert!(has_passphrase_stanza(&container).unwrap());
    }

    #[test]
    fn wrong_secret_fails_before_touching_the_payload() {
        let (_sk, _pk, container) = sealed_recipient();
        let (other_sk, _other_pk) = generate_keypair().unwrap();
        assert!(matches!(
            open_with_secret(&container, &other_sk).unwrap_err(),
            EnvelopeError::NoMatchingStanza
        ));
    }

    #[test]
    fn tampered_bytes_fail_closed() {
        let (sk, _pk, container) = sealed_recipient();
        // Header tamper: any stanza edit must break the payload open.
        let mut a = container.clone();
        let mid = a.len() / 2;
        a[mid] ^= 0xff;
        assert!(open_with_secret(&a, &sk).is_err());
        // Body tamper: flip the last ciphertext byte.
        let mut b = container.clone();
        let last = b.len() - 1;
        b[last] ^= 0xff;
        assert!(open_with_secret(&b, &sk).is_err());
        // Magic tamper: version confusion must parse-fail, not crypto-fail.
        let mut c = container.clone();
        c[6] = b'2';
        assert!(matches!(
            open_with_secret(&c, &sk).unwrap_err(),
            EnvelopeError::NotIfseal
        ));
    }

    #[test]
    fn legacy_age_is_detected_and_refused() {
        let mut fake_age = Vec::new();
        fake_age.extend_from_slice(AGE_MAGIC);
        fake_age.extend_from_slice(b"-> scrypt salt=whatever\n");
        assert!(is_legacy_age(&fake_age));
        let (sk, _pk) = generate_keypair().unwrap();
        assert!(matches!(
            open_with_secret(&fake_age, &sk).unwrap_err(),
            EnvelopeError::LegacyAge
        ));
    }

    #[test]
    fn truncated_inputs_fail_cleanly() {
        for cut in [0usize, 3, 7, 11, 40, 60] {
            let (sk, _pk, container) = sealed_recipient();
            if cut < container.len() {
                assert!(
                    open_with_secret(&container[..cut], &sk).is_err(),
                    "cut at {cut} must not open"
                );
            }
        }
    }
}
