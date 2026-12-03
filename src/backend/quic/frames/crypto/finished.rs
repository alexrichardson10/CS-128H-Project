use hmac_sha256::{HMAC};
use crate::backend::crypto::hkdf::hkdf_expand_label;
use crate::backend::server::connection::Connection;
use crate::backend::utils::Serialize;

#[derive(Clone, Debug)]
pub struct Finished {
    verify_data: Vec<u8>,
}

impl Serialize for Finished {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.extend(self.verify_data.clone());

        result
    }
}

impl Finished {
    pub fn new(connection: &mut Connection) -> Finished {
        let finished_key: Vec<u8> = hkdf_expand_label(
            connection.tls_key_schedule.server_handshake_traffic_secret.as_ref().unwrap(),
            String::from("finished"),
            &Vec::new(),
            32
        );

        let verify_data: Vec<u8> = HMAC::mac(
            hmac_sha256::Hash::hash(&connection.transcript),
            &finished_key
        ).to_vec();

        Finished {
            verify_data
        }
    }
}