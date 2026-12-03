use std::env;
use std::path::PathBuf;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use crate::backend::server::connection::Connection;
use crate::backend::utils::Serialize;

#[derive(Debug, Clone)]
pub struct Certificate {
    certificate: Vec<u8>,
}

impl Serialize for Certificate {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        // no context
        result.push(0x00);

        let mut certificate_data: Vec<u8> = Vec::new();

        let length: u32 = self.certificate.len() as u32;
        certificate_data.push(((length >> 16) & 255) as u8);
        certificate_data.push(((length >> 8) & 255) as u8);
        certificate_data.push((length & 255) as u8);

        certificate_data.extend(&self.certificate);

        certificate_data.extend([0x00, 0x00]);

        let length: u32 = certificate_data.len() as u32;
        result.push(((length >> 16) & 255) as u8);
        result.push(((length >> 8) & 255) as u8);
        result.push((length & 255) as u8);

        result.extend(certificate_data);

        result
    }
}

impl Certificate {
    /// Loads a certificate from a known location in memory. Panics if not found.
    pub fn new(_: &mut Connection) -> Certificate {
        let user_path: String = env::var("USERPROFILE").unwrap();

        let path: PathBuf = PathBuf::from(user_path)
            .join("AppData")
            .join("Local")
            .join("cs_128h_project")
            .join("certificates")
            .join("server.pem");

        let certificate: Vec<u8> = CertificateDer::from_pem_file(&path)
            .unwrap().to_vec();

        Certificate {
            certificate
        }
    }
}