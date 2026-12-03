use crate::backend::crypto::diffie_hellman::Keys;
use crate::backend::quic::frames::crypto::Extension;
use crate::backend::server::connection::Connection;
use crate::backend::utils::Serialize;

#[derive(Debug, Clone)]
/// Contains the data for a ServerHello handshake message
pub struct ServerHello {
    legacy_version: u16, /* TLS v1.2 */
    random: [u8; 32],
    legacy_session_id_echo: Vec<u8>,
    cipher_suite: u16,
    legacy_compression_method: u8, // could probably remove this but oh well
    extensions: Vec<Extension>,
}

impl Serialize for ServerHello {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();
        
        let mut body: Vec<u8> = Vec::new();
        body.push(((self.legacy_version >> 8) & 255) as u8);
        body.push((self.legacy_version & 255) as u8);

        body.extend(&self.random);

        body.push(self.legacy_session_id_echo.len() as u8);
        body.extend(&self.legacy_session_id_echo);

        body.push(((self.cipher_suite >> 8) & 255) as u8);
        body.push((self.cipher_suite & 255) as u8);

        body.push(self.legacy_compression_method);

        let mut extensions_len: u16 = 0;
        for extension in &self.extensions {
            extensions_len += extension.serialize().len() as u16;
        }

        body.push(((extensions_len >> 8) & 255) as u8);
        body.push((extensions_len & 255) as u8);

        for extension in &self.extensions {
            body.extend(extension.serialize());
        }
        
        result.extend(body);

        result
    }
}

impl ServerHello {
    /// Need to provide a connection to use here, must ensure public key matches.
    /// It'd be awfully counterproductive to make a new one for just here,
    /// wouldn't it?
    pub fn new(connection: &mut Connection) -> ServerHello {
        let legacy_version = 0x0303;

        // I really hope I didn't need to save this
        let random: [u8; 32] = rand::random::<[u8; 32]>();

        // this is stupid and bad, but I don't care.
        let legacy_session_id_echo: Vec<u8> = connection.legacy_session_id.clone();

        let cipher_suite: u16 = 0x1301;

        let legacy_compression_method: u8 = 0;

        let mut extensions: Vec<Extension> = Vec::new();
        // these probably shouldn't be hard-coded THIS badly, but it's fine
        extensions.push(Extension {
            extension_type: 43,
            extension_data: Vec::from([0x03, 0x04])
        });
        extensions.push(Extension {
            extension_type: 51,
            extension_data: Vec::from([0x00, 0x1d, 0x00, 0x20])
        });

        if connection.keys.public_key.is_none() {
            connection.keys = Keys::new();
        }

        extensions[1].extension_data.extend(connection.keys.public_key.clone().unwrap());

        ServerHello {
            legacy_version,
            random,
            legacy_session_id_echo,
            cipher_suite,
            legacy_compression_method,
            extensions,
        }
    }
}