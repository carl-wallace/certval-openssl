//! Providers mixed in one environment: each plug point is given exactly one implementation, some
//! this provider's and some certval-cms's RustCrypto software, with nothing to fall back to, so each
//! operation can only have been performed by the one assigned it.
//!
//! | Plug point                                  | Implementation        |
//! |---------------------------------------------|-----------------------|
//! | content encryption                          | OpenSSL               |
//! | content decryption                          | RustCrypto            |
//! | key transport                               | RustCrypto            |
//! | key agreement                               | OpenSSL               |
//! | hashing and signature verification (certval)| OpenSSL               |
//! | the signer's key                            | RustCrypto            |
//! | the recipient's key, found through a source | OpenSSL               |
//!
//! A message is signed, enveloped to an RSA and an EC recipient, then decrypted and verified.

#![cfg(feature = "cms")]

use std::sync::Arc;

use certval::PkiEnvironment;
use certval_cms::{
    decrypt_content_rust_crypto, encrypt_key_transport_rust_crypto, CmsEnvironment,
    ContentEncryptionAlgorithm, EnvelopedDataBuilder, KeyAgreeRecipient, KeyAgreementAlgorithm,
    KeyTransRecipient, KeyTransportAlgorithm, KeyWrapAlgorithm, SignedDataBuilder, Signer,
    SignerPolicy, SoftwareSigningKey,
};
use certval_openssl::{OpenSslCrypto, OpenSslRecipientKey};
use cms::content_info::ContentInfo;
use const_oid::db::rfc5911::{ID_DATA, ID_SIGNED_DATA};
use der::{Any, Decode, Encode};
use getrandom::SysRng;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::{extension::SubjectKeyIdentifier, X509Builder, X509NameBuilder};
use rand_core::UnwrapErr;
use x509_cert::Certificate;

const MESSAGE: &[u8] = b"certval-cms with providers mixed";

/// A certificate for `key` with a subject key identifier and serial number `serial`, issued by a
/// throwaway P-256 CA. Nothing is vetted here, so the CA need not be trusted.
fn certificate(key: &PKey<Private>, serial: u32) -> Certificate {
    let ca = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "certval mixed providers")
        .unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let skid = SubjectKeyIdentifier::new()
        .build(&builder.x509v3_context(None, None))
        .unwrap();
    builder.append_extension(skid).unwrap();
    builder.sign(&ca, MessageDigest::sha256()).unwrap();
    Certificate::from_der(&builder.build().to_der().unwrap()).unwrap()
}

#[test]
fn one_message_through_providers_mixed_per_plug_point() {
    // Hashing and signature verification: OpenSSL alone.
    let mut pe = PkiEnvironment::default();
    pe.add_calculate_hash_callback(OpenSslCrypto::new());
    pe.add_verify_signature_message_callback(OpenSslCrypto::new());
    pe.add_verify_signature_digest_callback(OpenSslCrypto::new());

    let mut env = CmsEnvironment::new();
    env.set_pki_environment(Arc::new(pe));
    env.add_encrypt_content_callback(OpenSslCrypto::new());
    env.add_decrypt_content_callback(decrypt_content_rust_crypto);
    env.add_encrypt_key_transport_callback(encrypt_key_transport_rust_crypto);
    env.add_encrypt_key_agreement_callback(OpenSslCrypto::new());

    // The signer's key is held by RustCrypto.
    let signer_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let signer_cert = certificate(&signer_key, 1);
    let signer = SoftwareSigningKey::from_pkcs8_der(
        signer_cert,
        &signer_key.private_key_to_pkcs8().unwrap(),
    )
    .unwrap();

    // The recipients' keys are held by OpenSSL; the EC recipient's is registered as a source.
    let rsa_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let rsa_cert = certificate(&rsa_key, 2);
    let ec_key = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::SECP384R1).unwrap()).unwrap(),
    )
    .unwrap();
    let ec_cert = certificate(&ec_key, 3);
    let rsa_recipient = OpenSslRecipientKey::new(rsa_cert.clone(), rsa_key).unwrap();
    env.add_recipient_credential_source(SingleRecipientCredential::new(Arc::new(
        OpenSslRecipientKey::new(ec_cert.clone(), ec_key).unwrap(),
    )));

    // Signed with the RustCrypto key, the message digest computed by OpenSSL.
    let signed = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&signer))
        .build(&env)
        .unwrap()
        .content_info;

    // Enveloped by OpenSSL's AES-GCM, to an RSA recipient by RustCrypto's key transport and an EC
    // recipient by OpenSSL's key agreement.
    let mut rng = UnwrapErr(SysRng);
    let signed_der = signed.content.to_der().unwrap();
    let mut builder =
        EnvelopedDataBuilder::new(&signed_der, ContentEncryptionAlgorithm::Aes256Cbc).unwrap();
    builder.content_type(ID_SIGNED_DATA);
    let enveloped = builder
        .add_recipient(
            KeyTransRecipient::from_certificate(
                &env,
                &rsa_cert,
                None,
                KeyTransportAlgorithm::RsaOaepSha256,
            )
            .unwrap(),
        )
        .add_recipient(
            KeyAgreeRecipient::from_certificate(
                &env,
                &ec_cert,
                None,
                KeyAgreementAlgorithm::EcdhSha384,
                KeyWrapAlgorithm::Aes256,
                None,
            )
            .unwrap(),
        )
        .build_content_info(&env, &mut rng)
        .unwrap();

    // Decrypted for the EC recipient, its key found through the source, the content decrypted by
    // RustCrypto; then the SignedData inside it verified by OpenSSL.
    let decrypted = env.decrypt_enveloped_data(&enveloped, None).unwrap();
    assert_eq!(decrypted.recipient_index, 1);
    assert_eq!(decrypted.content_type, ID_SIGNED_DATA);
    let verified = env
        .verify_signed_data(
            &inner(&decrypted.content),
            None,
            None,
            SignerPolicy::AllMustVerify,
        )
        .unwrap();
    assert_eq!(verified.verified_signers.len(), 1);
    assert_eq!(verified.content_type, ID_DATA);
    assert_eq!(verified.content, MESSAGE);

    // The RSA recipient decrypts it too, with its OpenSSL key passed directly.
    let decrypted = env
        .decrypt_enveloped_data(&enveloped, Some(&rsa_recipient))
        .unwrap();
    let verified = env
        .verify_signed_data(
            &inner(&decrypted.content),
            None,
            None,
            SignerPolicy::AllMustVerify,
        )
        .unwrap();
    assert_eq!(verified.content, MESSAGE);
}

/// The SignedData an EnvelopedData carried, back in a ContentInfo: nested content is the inner
/// structure itself, its type given by the enclosing layer (RFC 5652, section 5.2).
fn inner(signed_data: &[u8]) -> ContentInfo {
    ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::from_der(signed_data).unwrap(),
    }
}

/// A recipient credential source holding one credential, returned for an identifier that names its
/// certificate.
struct SingleRecipientCredential(certval_cms::SharedRecipientCredential);

impl SingleRecipientCredential {
    fn new(credential: certval_cms::SharedRecipientCredential) -> Self {
        Self(credential)
    }
}

impl certval_cms::RecipientCredentialSource for SingleRecipientCredential {
    fn find_recipient_credential(
        &self,
        _env: &certval_cms::CmsEnvironment,
        rid: &cms::enveloped_data::RecipientIdentifier,
    ) -> certval_cms::Result<Option<certval_cms::SharedRecipientCredential>> {
        Ok(certval_cms::recipient_matches(rid, self.0.certificate()).then(|| self.0.clone()))
    }
}
