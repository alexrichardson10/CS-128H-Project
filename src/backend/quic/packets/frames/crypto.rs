use crate::backend::quic::packets::utils::decode_variable_length_integer;
use crate::backend::server::connection::Connection;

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

#[derive(Default)]
/// The associated cryptographic data for a connection to a client.
pub struct CryptoData {

}

#[derive(Debug, Clone)]
pub struct Crypto {
    pub offset: u64, // variable length integer
    pub length: u64, // also a variable length integer
    pub crypto_data: Vec<u8>,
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

        let crypto_data: Vec<u8> = data[*position..(*position + length as usize)].to_vec();

        *position += length as usize;

        Crypto {
            offset,
            length,
            crypto_data,
        }
    }

    pub fn parse(connection: &mut Connection, frames: &mut Vec<Crypto>) {
        // there can't be anything to do to an empty stream
        if frames.len() == 0 {
            return;
        }

        // finds the order of frames
        let mut order: Vec<&Crypto> = Vec::new();

        // basically an insertion sort on the frames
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
            bytes.extend(frame.crypto_data.clone());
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

            if bytes.len() < (position + length as usize + 4) {
                return
            }

            // past this point we know that the entire packet is present, so no more
            // size checks are necessary

            // initial packet
            if bytes[position] == 0x01 {
                position += 4;


            }

            // not an initial packet, don't care about parsing it.
            else {
                todo!()
            }
        }
    }
}