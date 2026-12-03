use std::{env, fs};
use std::path::PathBuf;
use rsa::pss::SigningKey;
use rsa::{PrivateKey};
use rsa::pkcs8::DecodePrivateKey;
use rsa::sha2::Sha256;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use crate::backend::server::connection::Connection;
use crate::backend::utils::Serialize;

#[derive(Clone, Debug)]
pub struct CertificateVerify {
    signature: Vec<u8>,
}

impl Serialize for CertificateVerify {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.extend([0x08, 0x04]);

        let signature_len: u16 = self.signature.len() as u16;
        result.push((signature_len >> 8) as u8);
        result.push((signature_len & 0xff) as u8);

        result.extend(&self.signature);

        result
    }
}

impl CertificateVerify {
    pub fn new(connection: &mut Connection) -> CertificateVerify {
        let mut material_to_be_signed: Vec<u8> = vec![0x20; 64];

        material_to_be_signed.extend(
            b"TLS 1.3, server CertificateVerify"
        );
        material_to_be_signed.push(0x00);
        material_to_be_signed.extend(hmac_sha256::Hash::hash(&connection.transcript));

        let user_path: String = env::var("USERPROFILE").unwrap();

        let path: PathBuf = PathBuf::from(user_path)
            .join("AppData")
            .join("Local")
            .join("cs_128h_project")
            .join("certificates")
            .join("server-key.pem");

        let pem: String = fs::read_to_string(path).unwrap();
        let private_key: PrivateKey = PrivateKey::from_pkcs8_pem(&pem).unwrap();

        let signing_key: SigningKey<Sha256> = SigningKey::<Sha256>::new_with_salt_len(
            private_key,
            32
        );

        let signature: Vec<u8> = signing_key.sign_with_rng(
            &mut rand::rng(),
            &material_to_be_signed
        ).to_vec();
        
        CertificateVerify {
            signature
        }
    }
}