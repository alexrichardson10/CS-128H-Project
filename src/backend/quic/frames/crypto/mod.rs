pub mod server_hello;
pub mod client_hello;
pub mod encrypted_extensions;
pub mod certificate;
pub mod certificate_verify;
pub mod finished;

use crate::backend::quic::frames::crypto::certificate::Certificate;
use crate::backend::quic::frames::crypto::certificate_verify::CertificateVerify;
use crate::backend::quic::frames::crypto::client_hello::ClientHello;
use crate::backend::quic::frames::crypto::encrypted_extensions::EncryptedExtensions;
use crate::backend::quic::frames::crypto::finished::Finished;
use crate::backend::quic::frames::crypto::server_hello::ServerHello;
use crate::backend::quic::utils::{decode_variable_length_integer, encode_variable_length_integer};
use crate::backend::server::connection::Connection;
use crate::backend::utils::Serialize;

#[repr(u8)]
#[derive(Debug)]
pub enum HandshakeType {
    // ClientHello = 1,
    ServerHello = 2,
    //NewSessionTicket = 4,
    //EndOfEarlyData = 5,
    EncryptedExtensions = 8,
    Certificate = 11,
    //CertificateRequest = 13,
    CertificateVerify = 15,
    Finished = 20,
    //KeyUpdate = 24,
    //MessageHash = 254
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

#[derive(Debug, Clone, Default)]
/// The associated cryptographic data for a connection to a client.
pub enum CryptoData {
    #[default] WhoCares, // for when I don't care, actively choosing to ignore contents
    ServerHello(ServerHello),
    EncryptedExtensions(EncryptedExtensions),
    Certificate(Certificate),
    CertificateVerify(CertificateVerify),
    Finished(Finished),
}

impl Serialize for CryptoData {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        let (message_type, serialized_data) = match self {
            CryptoData::WhoCares => (0xff, vec![]),
            CryptoData::ServerHello(server_hello) =>
                (0x02, server_hello.serialize()),
            CryptoData::EncryptedExtensions(encrypted_extensions) =>
                (0x08, encrypted_extensions.serialize()),
            CryptoData::Certificate(certificate) =>
                (0x0b, certificate.serialize()),
            CryptoData::CertificateVerify(certificate_verify) =>
                (0x0f, certificate_verify.serialize()),
            CryptoData::Finished(finished) =>
                (0x14, finished.serialize()),
        };

        result.push(message_type);

        let length: u32 = serialized_data.len() as u32;
        result.push(((length >> 16) & 255) as u8);
        result.push(((length >> 8) & 255) as u8);
        result.push((length & 255) as u8);

        result.extend(serialized_data);

        result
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
                ClientHello::from(connection, &bytes, &mut position, length);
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
            HandshakeType::ServerHello => CryptoData::ServerHello(
                ServerHello::new(connection)
            ),
            HandshakeType::EncryptedExtensions => CryptoData::EncryptedExtensions(
                EncryptedExtensions::new(connection)
            ,),
            HandshakeType::Certificate => CryptoData::Certificate(
                Certificate::new(connection)
            ),
            HandshakeType::CertificateVerify => CryptoData::CertificateVerify(
                CertificateVerify::new(connection)
            ),
            HandshakeType::Finished => CryptoData::Finished(
                Finished::new(connection)
            )
        };

        let offset: u64 = connection.crypto_offset as u64;

        // yes, I know this is redundant
        // no, I don't care
        let length: u64 = crypto_data.serialize().len() as u64;
        connection.crypto_offset += length as usize;

        let crypto_bytes: Option<Vec<u8>> = Some(crypto_data.serialize());

        // println!("Bytes for message {handshake_type:?} are {crypto_bytes:?}");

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