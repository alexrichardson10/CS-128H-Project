use crate::backend::crypto::diffie_hellman::Keys;
use crate::backend::quic::packets::utils::{decode_variable_length_integer, encode_variable_length_integer};
use crate::backend::server::connection::Connection;
use crate::backend::utils::{Serialize};

pub enum HandshakeType {
    ClientHello = 1,
    ServerHello = 2,
    NewSessionTicket = 4,
    EndOfEarlyData = 5,
    EncryptedExtensions = 8,
    Certificate = 11,
    CertificateRequest = 13,
    CertificateVerify = 15,
    Finished = 20,
    KeyUpdate = 24,
    MessageHash = 254
}

#[derive(Debug, Clone)]
pub struct Extension {
    extension_type: u16, // this should probably be an enum, but I don't feel like making one
    extension_data: Vec<u8>,
}

impl Serialize for Extension {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.push(((self.extension_type >> 8) & 255) as u8);
        result.push((self.extension_type & 255) as u8);

        let len: u16 = self.extension_data.len() as u16;
        result.push(((len >> 8) & 255) as u8);
        result.push((len & 255) as u8);

        result.extend(&self.extension_data);

        result
    }
}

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

        result.push(0x02);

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

        let length: u32 = body.len() as u32;
        result.push(((length >> 16) & 255) as u8);
        result.push(((length >> 8) & 255) as u8);
        result.push((length & 255) as u8);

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

#[derive(Debug, Clone, Default)]
/// The associated cryptographic data for a connection to a client.
pub enum CryptoData {
    #[default] WhoCares, // for when I don't care, actively choosing to ignore contents
    ServerHello(ServerHello),
}

impl Serialize for CryptoData {
    fn serialize(&self) -> Vec<u8> {
        match self {
            CryptoData::WhoCares => vec![],
            CryptoData::ServerHello(server_hello) => server_hello.serialize(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Crypto {
    pub offset: u64, // variable length integer
    pub length: u64, // also a variable length integer
    pub crypto_bytes: Option<Vec<u8>>,
    pub crypto_data: CryptoData,
}

impl Crypto {
    pub fn from(data: &Vec<u8>, position: &mut usize) -> Crypto {
        *position += 1;

        let (offset_bytes, offset) =
            decode_variable_length_integer(&data[(*position)..].to_vec()).unwrap();

        *position += offset_bytes as usize;

        let (length_bytes, length) =
            decode_variable_length_integer(&data[(*position)..].to_vec()).unwrap();

        *position += length_bytes as usize;

        let crypto_bytes: Option<Vec<u8>> = Some(
            data[*position..(*position + length as usize)].to_vec()
        );
        // choosing here to not actually parse crypto data, later me problem
        let crypto_data: CryptoData = CryptoData::WhoCares;

        *position += length as usize;

        Crypto {
            offset,
            length,
            crypto_bytes,
            crypto_data,
        }
    }

    pub fn parse(connection: &mut Connection) {
        let frames: &Vec<Crypto> = &connection.pending_crypto_stream;

        // there can't be anything to do to an empty stream
        if frames.len() == 0 {
            return;
        }

        // finds the order of frames
        let mut order: Vec<&Crypto> = Vec::new();

        // basically an insertion sort on the frames
        // I know this is slow, but I already made it so its staying
        for i in 0..frames.len() {
            order.push(&frames[i]);
            for j in (1..=i).rev() {
                if order[j].offset < order[j - 1].offset {
                    order[j] = order[j - 1];
                    order[j - 1] = &frames[i]
                } else {
                    break;
                }
            }
        }

        // stores the areas where a frame is missing
        let mut gaps: Vec<u64> = Vec::new();
        let mut total_length: u64 = 0;

        for frame in &order {
            if frame.offset != total_length {
                gaps.push(frame.offset)
            }

            total_length += frame.length;
        }

        // there is some missing frame, can not continue
        if gaps.len() != 0 {
            return;
        }

        // combining all the frames into one stream of data
        let mut bytes: Vec<u8> = Vec::new();
        for frame in order {
            bytes.extend(frame.crypto_bytes.clone().unwrap());
        }

        // too short-- can't attempt to extract length data
        let mut position: usize = 0;

        while position < bytes.len() {
            if bytes.len() < position + 4 {
                return;
            }

            let length: usize = u32::from_be_bytes([
                0u8,
                bytes[position + 1],
                bytes[position + 2],
                bytes[position + 3],
            ]) as usize;

            if bytes.len() < (position + length + 4) {
                return;
            }

            // past this point we know that the entire packet is present, so no more
            // size checks are necessary

            // client hello
            if bytes[position] == 0x01 {
                connection.transcript.extend(
                    bytes[position..(position + length + 4)].to_vec()
                );

                position += 4;

                // this is from the legacy version
                position += 2;

                // from the random
                position += 32;

                let legacy_length: usize = bytes[position] as usize;
                position += 1;
                connection.legacy_session_id = bytes[position..position + legacy_length].to_vec();
                position += legacy_length;

                let cypher_suites_length: usize =
                    (bytes[position] as usize * 256) + bytes[position + 1] as usize;
                position += 2;

                // todo: cypher_suites
                position += cypher_suites_length;

                let legacy_compression_methods_length: usize = bytes[position] as usize;
                position += 1;

                // todo: legacy compression methods
                position += legacy_compression_methods_length;

                let extensions_length: usize =
                    (bytes[position] as usize * 256) + bytes[position + 1] as usize;
                position += 2;
                let extensions_end: usize = position + extensions_length;

                while position < extensions_end {
                    let extension_type: u16 =
                        (bytes[position] as u16 * 256) + bytes[position + 1] as u16;
                    position += 2;

                    let extension_length: u16 =
                    (bytes[position] as u16 * 256) + bytes[position + 1] as u16;
                    position += 2;

                    // key_share
                    if extension_type == 0x33 {
                        let shares_length: u16 =
                            (bytes[position] as u16 * 256) + bytes[position + 1] as u16;
                        position += 2;

                        let shares_end: usize = position + shares_length as usize;

                        while position < shares_end {
                            let group: u16 =
                                (bytes[position] as u16 * 256) + bytes[position + 1] as u16;
                            position += 2;

                            let key_length: u16 =
                                (bytes[position] as u16 * 256) + bytes[position + 1] as u16;
                            position += 2;

                            if group == 0x001d {
                                if connection.keys.public_key.is_none() {
                                    connection.keys = Keys::new();
                                }

                                connection.keys.calculate_shared_secret(
                                    bytes[position..position + key_length as usize].to_vec(),
                                );
                            }

                            position += key_length as usize;
                        }
                    }

                    else {

                        position += extension_length as usize;
                    }
                }

                // Wow, definitely parsed correctly. A++++ quality, going to push it to main :)
                // THIS IS BEING USED TO DETERMINE WHETHER THE FIRST PHASE OF CONNECTION IS DONE
                // PROPERLY. PROBABLY BAD
                if connection.current_state < 1 {
                    connection.current_state = 1
                }
            }

            // not an initial packet, don't care about parsing it.
            else {
                // unimplemented
                return;
            }
        }
    }

    pub fn new(connection: &mut Connection, handshake_type: HandshakeType) -> Crypto {
        let crypto_data: CryptoData = match handshake_type {
            HandshakeType::ServerHello => CryptoData::ServerHello(ServerHello::new(connection)),
            _ => panic!()
        };

        let offset: u64 = 0;

        // yes, I know this is redundant
        // no, I don't care
        let length: u64 = crypto_data.serialize().len() as u64;

        let crypto_bytes: Option<Vec<u8>> = Some(crypto_data.serialize());

        connection.transcript.extend(crypto_bytes.as_ref().unwrap());

        Crypto {
            offset,
            length,
            crypto_bytes,
            crypto_data,
        }
    }
    
    pub fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.push(0x06);

        // yes this is inefficient
        // guess what? I still don't care
        result.extend(encode_variable_length_integer(8, self.offset).unwrap());
        result.extend(encode_variable_length_integer(8, self.length).unwrap());
        result.extend(self.crypto_data.serialize());

        result
    }
}