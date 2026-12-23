//! TLS certificate handling for the connect sequence (sans-IO). The TLS *handshake* itself runs in
//! the I/O adapter (rustls is its own sans-IO state machine — shuttling its records through our
//! connect machine would add nothing; see ADR-0002). What the core owns is the pure,
//! RDP-relevant step: given the server's leaf certificate, extract the `subjectPublicKey` that
//! CredSSP later binds to (`pubKeyAuth`, `docs/map/territory/tls-transport-security.md` —
//! FreeRDP/IronRDP convention binds to the certificate's `subjectPublicKey`, the inner BIT STRING
//! of the `SubjectPublicKeyInfo`, **not** the whole `SubjectPublicKeyInfo` and not the whole
//! certificate). Binding to the full SPKI makes a Windows server reject the channel binding and
//! abort the TLS session (proven on the real VM, slice-3): the server hashes only the inner key, so
//! we must too.

use x509_cert::Certificate;
use x509_cert::der::asn1::{Any, ContextSpecific, ObjectIdentifier};
use x509_cert::der::oid::db::rfc5912;
use x509_cert::der::{Decode, SliceReader, TagNumber};
use x509_cert::spki::AlgorithmIdentifierOwned;

/// Why extracting the server public key failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsCertError {
    /// The certificate DER could not be parsed as an X.509 certificate.
    MalformedCertificate,
    /// The parsed certificate's `SubjectPublicKeyInfo` could not be re-encoded to DER.
    PublicKeyEncoding,
}

/// Extract the server's `subjectPublicKey` from its leaf TLS certificate (`cert_der`), returning the
/// inner public-key bytes — the contents of the `SubjectPublicKeyInfo`'s `subjectPublicKey` BIT
/// STRING (for RSA, the DER `RSAPublicKey { modulus, exponent }`), **not** the enclosing
/// `SubjectPublicKeyInfo` and **not** the certificate. This is the exact value CredSSP's `pubKeyAuth`
/// binding hashes (FreeRDP / ironrdp `extract_tls_server_public_key` convention); a Windows server
/// hashes the same inner key and aborts the TLS session if our binding disagrees.
pub fn extract_subject_public_key(cert_der: &[u8]) -> Result<Vec<u8>, TlsCertError> {
    let cert = Certificate::from_der(cert_der).map_err(|_| TlsCertError::MalformedCertificate)?;
    cert.tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .map(<[u8]>::to_vec)
        // `None` only if the BIT STRING is not byte-aligned, which a valid public key never is.
        .ok_or(TlsCertError::PublicKeyEncoding)
}

/// The hash a server certificate's `tls-server-end-point` channel binding is made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndPointHash {
    /// SHA-224.
    Sha224,
    /// SHA-256, also for a certificate signed over MD5 or SHA-1.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

/// Which hash of the leaf certificate `cert_der` its `tls-server-end-point` channel binding
/// carries (RFC 5929 section 4.1): the one its signature algorithm uses, with SHA-256 in place of
/// MD5 and SHA-1.
///
/// `None` where RFC 5929 leaves the binding undefined, a signature algorithm with no hash of its
/// own such as Ed25519 or with two different ones, and for an algorithm this function does not
/// know.
pub fn end_point_hash(cert_der: &[u8]) -> Result<Option<EndPointHash>, TlsCertError> {
    let cert = Certificate::from_der(cert_der).map_err(|_| TlsCertError::MalformedCertificate)?;
    let algorithm = cert.signature_algorithm();
    let hash = if algorithm.oid == rfc5912::ID_RSASSA_PSS {
        pss_hash(algorithm.parameters.as_ref())
    } else {
        SIGNATURE_HASHES
            .iter()
            .find(|(signature, _)| *signature == algorithm.oid)
            .map(|(_, hash)| *hash)
    };
    Ok(hash.and_then(|hash| match hash {
        rfc5912::ID_MD_5 | rfc5912::ID_SHA_1 | rfc5912::ID_SHA_256 => Some(EndPointHash::Sha256),
        rfc5912::ID_SHA_224 => Some(EndPointHash::Sha224),
        rfc5912::ID_SHA_384 => Some(EndPointHash::Sha384),
        rfc5912::ID_SHA_512 => Some(EndPointHash::Sha512),
        _ => None,
    }))
}

/// `ecdsa-with-SHA1` (RFC 5758 section 3.2).
const ECDSA_WITH_SHA_1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");

/// The signature algorithms whose OID names their hash: RSA with PKCS #1 v1.5 (RFC 8017 appendix
/// A.2.4) and ECDSA (RFC 5758 section 3.2).
const SIGNATURE_HASHES: [(ObjectIdentifier, ObjectIdentifier); 11] = [
    (rfc5912::MD_5_WITH_RSA_ENCRYPTION, rfc5912::ID_MD_5),
    (rfc5912::SHA_1_WITH_RSA_ENCRYPTION, rfc5912::ID_SHA_1),
    (rfc5912::SHA_224_WITH_RSA_ENCRYPTION, rfc5912::ID_SHA_224),
    (rfc5912::SHA_256_WITH_RSA_ENCRYPTION, rfc5912::ID_SHA_256),
    (rfc5912::SHA_384_WITH_RSA_ENCRYPTION, rfc5912::ID_SHA_384),
    (rfc5912::SHA_512_WITH_RSA_ENCRYPTION, rfc5912::ID_SHA_512),
    (ECDSA_WITH_SHA_1, rfc5912::ID_SHA_1),
    (rfc5912::ECDSA_WITH_SHA_224, rfc5912::ID_SHA_224),
    (rfc5912::ECDSA_WITH_SHA_256, rfc5912::ID_SHA_256),
    (rfc5912::ECDSA_WITH_SHA_384, rfc5912::ID_SHA_384),
    (rfc5912::ECDSA_WITH_SHA_512, rfc5912::ID_SHA_512),
];

/// The one hash `RSASSA-PSS-params` names, as `hashAlgorithm` and as the hash of MGF1, each SHA-1
/// when absent (RFC 4055 section 3.1).
fn pss_hash(params: Option<&Any>) -> Option<ObjectIdentifier> {
    let mut fields = SliceReader::new(params?.value()).ok()?;
    let mut field = |tag| {
        ContextSpecific::<AlgorithmIdentifierOwned>::decode_explicit(&mut fields, TagNumber(tag))
    };
    let hash = field(0)
        .ok()?
        .map_or(rfc5912::ID_SHA_1, |hash| hash.value.oid);
    let mask_hash = match field(1).ok()? {
        None => rfc5912::ID_SHA_1,
        Some(mask) if mask.value.oid == rfc5912::ID_MGF_1 => {
            let hash = mask.value.parameters?;
            hash.decode_as::<AlgorithmIdentifierOwned>().ok()?.oid
        }
        Some(_) => return None,
    };
    (hash == mask_hash).then_some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// One real certificate, generated once and reused as the mutation base.
    ///
    /// **Why a base at all, rather than only random bytes.** `Certificate::from_der` rejects a
    /// buffer at its outer tag almost immediately, so a generator that only produces random
    /// bytes asserts that the decoder refuses garbage — not that it survives something shaped
    /// like a certificate. #241 measured the difference: 300k small mutations of a real
    /// certificate produced **387 successful extractions**, i.e. they were reaching the decoder,
    /// while undirected buffers reached none. That is the same defect shape this repo already
    /// recorded once, where an `nscodec` property generated `1u8..=7` and ran green over a live
    /// panic; a generator bounded away from the interesting path asserts the generator.
    fn certificate_der() -> &'static [u8] {
        static CERT: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        CERT.get_or_init(|| {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
                .expect("rcgen generates a P-256 key");
            rcgen::CertificateParams::new(vec!["localhost".to_string()])
                .and_then(|params| params.self_signed(&key))
                .expect("rcgen generates a self-signed certificate")
                .der()
                .to_vec()
        })
    }

    /// Truncate the base certificate to `keep` of its length, then overwrite `edits` bytes.
    fn mutated(keep: f64, edits: &[(proptest::sample::Index, u8)]) -> Vec<u8> {
        let base = certificate_der();
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let len = ((base.len() as f64) * keep) as usize;
        let mut der = base[..len.min(base.len())].to_vec();
        for (index, byte) in edits {
            if !der.is_empty() {
                let at = index.index(der.len());
                der[at] = *byte;
            }
        }
        der
    }

    proptest! {
        /// [untrusted decode never panics]
        /// over the input space that actually reaches `x509_cert`'s decoder.
        ///
        /// [untrusted decode never panics]: https://github.com/kihyun1998/justrdp/blob/master/docs/map/invariant/untrusted-decode-never-panics.md
        #[test]
        fn extract_subject_public_key_never_panics_on_a_mutated_certificate(
            keep in 0.0f64..=1.0,
            edits in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 0..4),
        ) {
            let der = mutated(keep, &edits);
            let _ = extract_subject_public_key(&der);
        }

        /// And over undirected bytes, which is the shape a hostile server is free to send even
        /// though it exercises the outer tag rather than the structure behind it. Kept as a
        /// *second* property rather than folded in, so neither generator can be mistaken for
        /// covering what the other reaches.
        #[test]
        fn extract_subject_public_key_never_panics_on_arbitrary_bytes(
            bytes in proptest::collection::vec(any::<u8>(), 0..2048),
        ) {
            let _ = extract_subject_public_key(&bytes);
        }

        #[test]
        fn end_point_hash_never_panics_on_a_mutated_certificate(
            keep in 0.0f64..=1.0,
            edits in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 0..4),
        ) {
            let _ = end_point_hash(&mutated(keep, &edits));
        }

        #[test]
        fn end_point_hash_never_panics_on_pss_parameters(
            params in proptest::collection::vec(any::<u8>(), 0..100),
            shaped in any::<bool>(),
        ) {
            const RSA: [u8; 10] = [0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01];
            let algorithm = |last: u8, params: &[u8]| {
                tlv(0x30, &[&RSA[..], &[last], params].concat())
            };
            let params = if shaped {
                tlv(0xA1, &algorithm(0x08, &params))
            } else {
                params
            };
            let algorithm = algorithm(0x0A, &tlv(0x30, &params));
            let _ = end_point_hash(&signed_with(&algorithm));
        }
    }

    /// **The generator's reach, asserted rather than assumed.** A no-panic property is only worth
    /// its runtime if its inputs get past the first byte, and nothing about a green property says
    /// they did. This pins that the mutation strategy still lands inside the decoder often enough
    /// to matter; if `rcgen` or `x509-cert` ever changes such that every mutant bounces off the
    /// outer tag, this goes red while the properties above stay green.
    ///
    /// **Measured when written: 355 of 512** single-byte mutants still extract a key, so the
    /// sweep lands well inside the structure rather than scraping its edge.
    #[test]
    fn the_mutation_generator_still_reaches_the_decoder() {
        let base = certificate_der();
        let mut extracted = 0usize;
        // A deterministic sweep rather than a random one: flip one byte at each of 512 evenly
        // spaced offsets over the whole certificate.
        for step in 0..512usize {
            let at = step * base.len() / 512;
            let mut der = base.to_vec();
            der[at] ^= 0xFF;
            if extract_subject_public_key(&der).is_ok() {
                extracted += 1;
            }
        }
        assert!(
            extracted > 0,
            "no single-byte mutant reached a successful extraction — the generator is asserting              the outer tag, not the decoder"
        );
    }

    #[test]
    fn extracts_the_inner_subject_public_key_not_the_whole_spki() {
        // CredSSP's pubKeyAuth binds to the certificate's `subjectPublicKey` — the *inner* BIT STRING
        // contents of the SubjectPublicKeyInfo, NOT the whole SPKI structure (FreeRDP / ironrdp
        // convention). Binding to the full SPKI makes a Windows server reject the channel binding and
        // abort the TLS session — proven on the real VM in slice-3.
        use rcgen::PublicKeyData as _;
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = key.cert.der();
        // `subject_public_key_info()` is the *full* SPKI; the inner key is a proper subset.
        let full_spki = key.signing_key.subject_public_key_info();

        let inner = extract_subject_public_key(cert_der.as_ref()).unwrap();

        assert!(
            inner.len() < full_spki.len(),
            "extracted the whole SPKI ({} bytes) instead of the inner subjectPublicKey",
            inner.len()
        );
        assert!(
            full_spki
                .windows(inner.len())
                .any(|w| w == inner.as_slice()),
            "the inner subjectPublicKey must be contained verbatim within the full SPKI"
        );
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match body.len() {
            len @ 0..=0x7F => out.push(len as u8),
            len => {
                out.push(0x82);
                out.extend((len as u16).to_be_bytes());
            }
        }
        out.extend_from_slice(body);
        out
    }

    fn signed_with(algorithm: &[u8]) -> Vec<u8> {
        use x509_cert::der::Encode;
        let cert = Certificate::from_der(certificate_der()).unwrap();
        let mut body = cert.tbs_certificate().to_der().unwrap();
        body.extend_from_slice(algorithm);
        body.extend(cert.signature().to_der().unwrap());
        tlv(0x30, &body)
    }

    /// RFC 5929 section 4.1, over the OIDs of RFC 8017, RFC 5758, RFC 4055 and RFC 8410.
    #[test]
    fn the_end_point_hash_is_the_signatures_own_with_sha_256_for_md5_and_sha_1() {
        use EndPointHash::{Sha224, Sha256, Sha384, Sha512};
        const RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01];
        const ECDSA: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04];
        const SHA2: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
        let oid = |prefix: &[u8], last: &[u8]| tlv(0x06, &[prefix, last].concat());
        let plain = |oid: Vec<u8>| tlv(0x30, &oid);
        let pss = |params: &[u8]| tlv(0x30, &[oid(RSA, &[0x0A]), tlv(0x30, params)].concat());
        let sha_2 = |last: u8| tlv(0x30, &[oid(SHA2, &[last]), vec![0x05, 0x00]].concat());
        let salt = tlv(0xA2, &[0x02, 0x01, 0x20]);
        let mask =
            |generator: u8, hash: u8| tlv(0x30, &[oid(RSA, &[generator]), sha_2(hash)].concat());
        let pss_with = |hash: u8, mask: &[u8]| {
            pss(&[tlv(0xA0, &sha_2(hash)), tlv(0xA1, mask), salt.clone()].concat())
        };
        for (algorithm, expected) in [
            (plain(oid(RSA, &[0x04])), Some(Sha256)),
            (plain(oid(RSA, &[0x05])), Some(Sha256)),
            (plain(oid(RSA, &[0x0E])), Some(Sha224)),
            (plain(oid(RSA, &[0x0B])), Some(Sha256)),
            (plain(oid(RSA, &[0x0C])), Some(Sha384)),
            (plain(oid(RSA, &[0x0D])), Some(Sha512)),
            (plain(oid(ECDSA, &[0x01])), Some(Sha256)),
            (plain(oid(ECDSA, &[0x03, 0x01])), Some(Sha224)),
            (plain(oid(ECDSA, &[0x03, 0x02])), Some(Sha256)),
            (plain(oid(ECDSA, &[0x03, 0x03])), Some(Sha384)),
            (plain(oid(ECDSA, &[0x03, 0x04])), Some(Sha512)),
            (pss_with(0x01, &mask(0x08, 0x01)), Some(Sha256)),
            (pss_with(0x02, &mask(0x08, 0x02)), Some(Sha384)),
            (pss_with(0x03, &mask(0x08, 0x03)), Some(Sha512)),
            (pss(&[]), Some(Sha256)),
            (pss(&[tlv(0xA0, &sha_2(0x01)), salt.clone()].concat()), None),
            (pss(&tlv(0xA1, &mask(0x08, 0x01))), None),
            (pss_with(0x01, &mask(0x08, 0x02)), None),
            (pss_with(0x01, &mask(0x09, 0x01)), None),
            (pss_with(0x01, &tlv(0x30, &oid(RSA, &[0x08]))), None),
            (plain(oid(RSA, &[0x0A])), None),
            (plain(oid(&[0x2B, 0x65, 0x70], &[])), None),
        ] {
            assert_eq!(
                end_point_hash(&signed_with(&algorithm)),
                Ok(expected),
                "{algorithm:02x?}"
            );
        }
        assert_eq!(end_point_hash(certificate_der()), Ok(Some(Sha256)));
        assert_eq!(
            end_point_hash(&[0xDE, 0xAD]),
            Err(TlsCertError::MalformedCertificate)
        );
    }

    #[test]
    fn rejects_a_non_certificate_blob() {
        let garbage = [0xDE, 0xAD, 0xBE, 0xEF];
        assert_eq!(
            extract_subject_public_key(&garbage),
            Err(TlsCertError::MalformedCertificate)
        );
    }
}
