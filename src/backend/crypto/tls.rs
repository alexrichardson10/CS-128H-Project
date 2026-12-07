//use sha2::{Digest, Sha256};
use crate::backend::crypto::hkdf::{derive_secret, hkdf_extract};
//use crate::backend::crypto::diffie_hellman::{Keys};

#[derive(Default)]
pub struct TlsKeySchedule {
    early_secret: Option<Vec<u8>>,
    //binder_key: Option<Vec<u8>>,
    //client_early_traffic_secret: Option<Vec<u8>>,
    //early_exporter_master_secret: Option<Vec<u8>>,
    handshake_secret: Option<Vec<u8>>,
    pub client_handshake_traffic_secret: Option<Vec<u8>>,
    pub server_handshake_traffic_secret: Option<Vec<u8>>,
    master_secret: Option<Vec<u8>>,

    pub client_application_traffic_secret_0: Option<Vec<u8>>,
    pub server_application_traffic_secret_0: Option<Vec<u8>>,
    //exporter_master_secret: Option<Vec<u8>>,
    //resumption_master_secret: Option<Vec<u8>>
}

impl TlsKeySchedule {
    pub fn new() -> TlsKeySchedule {
        let mut result: TlsKeySchedule = Default::default();

        let mut zero_vec: Vec<u8> = Vec::new();
        zero_vec.resize(32, 0);

        result.early_secret = Some(
          hkdf_extract(
              &zero_vec,
              &zero_vec
          )
        );

        // Not important now
        /* result.binder_key = Some(
          derive_secret(
              result.early_secret.as_ref().unwrap(),
              String::from("ext binder"),
              &Vec::new()
          )
        ); */

        result
    }

    pub fn derive_handshake_secret(&mut self, shared_key: &Vec<u8>) {
        let mut zero_vec: Vec<u8> = Vec::new();
        zero_vec.resize(32, 0);

        self.handshake_secret = Some(
            hkdf_extract(
                &derive_secret(
                    self.early_secret.as_ref().unwrap(),
                    String::from("derived"),
                    &Vec::new()
                ),
                shared_key
            )
        );

        self.master_secret = Some(
            hkdf_extract(
                &derive_secret(
                    self.handshake_secret.as_ref().unwrap(),
                    String::from("derived"),
                    &Vec::new()
                ),
                &zero_vec
            )
        );
    }

    pub fn derive_handshake_traffic_secrets(&mut self, transcript: &Vec<u8>) {
        // let hashed_transcript: Vec<u8> = Sha256::digest(transcript).to_vec();

        self.client_handshake_traffic_secret = Some(
            derive_secret(
                self.handshake_secret.as_ref().unwrap(),
                String::from("c hs traffic"),
                transcript
            )
        );

        self.server_handshake_traffic_secret = Some(
            derive_secret(
                self.handshake_secret.as_ref().unwrap(),
                String::from("s hs traffic"),
                transcript
            )
        );
    }

    pub fn derive_application_traffic_secrets(&mut self, transcript: &Vec<u8>) {
        self.client_application_traffic_secret_0 = Some(
            derive_secret(
                self.master_secret.as_ref().unwrap(),
                String::from("c ap traffic"),
                transcript
            )
        );

        self.server_application_traffic_secret_0 = Some(
            derive_secret(
                self.master_secret.as_ref().unwrap(),
                String::from("s ap traffic"),
                transcript
            )
        );
    }
}