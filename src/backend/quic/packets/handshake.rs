use crate::backend::crypto::quic::{KeySet, QuicKeySchedule};
use crate::backend::crypto::{aead_aes_128_gcm, aes_128_ecb};
use crate::backend::quic::frames::ack::Ack;
use crate::backend::quic::frames::crypto::{Crypto, HandshakeType};
use crate::backend::quic::frames::Frame;
use crate::backend::quic::frames::ping::Ping;
use crate::backend::quic::packets::initial::InitialPacket;
use crate::backend::quic::packets::Packet;
use crate::backend::quic::utils::{decode_variable_length_integer, encode_variable_length_integer, reconstruct_packet_number};
use crate::backend::server::connection::Connection;
use crate::backend::utils::{u64_to_vec, Serialize, vec_to_u64, push_sorted};

#[derive(Debug, Clone)]
pub struct HandshakePacket {
    protected_first_byte: u8,
    first_byte: u8, // should be 111000XX once protection is removed

    version: [u8; 4],
    dc_id_len: u8,
    dc_id: Vec<u8>,
    sc_id_len: u8,
    sc_id: Vec<u8>,

    length_bytes_read: u64,
    length: u64,

    protected_packet_number: Vec<u8>,
    packet_number: Vec<u8>, // between 1 and 4 bytes, length is equal to the bottom
    // two bits of the first byte + 1
    pub reconstructed_packet_number: Vec<u8>,

    pub encrypted_packet_payload: Vec<u8>, // at least 1 byte
    pub packet_payload: Vec<u8>,

    pub authentication_tag: [u8; 16],
    pub associated_data: Vec<u8>,

    pub frames: Vec<Frame>,
}

pub enum HandshakePacketType {
    Ack,
    Handshake
}

impl HandshakePacket {
    pub fn from(
        connection: &mut Connection, 
        packet: &Vec<u8>, 
        location: &mut usize
    ) -> HandshakePacket {
        let start: usize = *location;
        
        // in order to read the full packet contents the header protection
        // needs to be removed first. we need to sample the first four bytes
        // after the start of the packet number field for this.

        *location += 1; // this bypasses the first byte, which is currently protected

        let version: [u8; 4] = packet[*location..(*location + 4)].try_into().unwrap();
        *location += 4;

        let dc_id_len: u8 = packet[*location];
        *location += 1;
        let dc_id: Vec<u8> = packet[*location..(*location + dc_id_len as usize)].to_vec();
        *location += dc_id_len as usize;

        let sc_id_len: u8 = packet[*location];
        *location += 1;
        let sc_id: Vec<u8> = packet[*location..(*location + sc_id_len as usize)].to_vec();
        *location += sc_id_len as usize;

        let (length_bytes_read, length) =
            decode_variable_length_integer(&packet[*location..].to_vec()).unwrap();
        *location += length_bytes_read as usize;
        let end: usize = *location + length as usize;

        // *location's start is now the beginning of the packet_number field
        let sample: [u8; 16] = packet[(*location + 4)..(*location + 20)].try_into().unwrap();

        // fun crypto stuff :(
        // must update key schedules with MORE FUN

        let quic_key_schedule: &QuicKeySchedule = &connection.quic_key_schedule;

        let client_handshake_keys: KeySet =
            quic_key_schedule.client_handshake_keys.clone().unwrap();

        let mask: [u8; 5] = aes_128_ecb::encrypt(
            client_handshake_keys.hp.try_into().unwrap(),
            sample)[0..5].try_into().unwrap();

        let first_byte: u8 = packet[start] ^ (mask[0] & 0x0f);

        let packet_number_length: u8 = (first_byte & 0x03) + 1;
        let protected_packet_number: Vec<u8> =
            packet[*location..(*location + packet_number_length as usize)].try_into().unwrap();
        let mut packet_number: Vec<u8> = protected_packet_number.clone();
        for i in 0..packet_number.len() {
            packet_number[i] ^= mask[i + 1];
        }
        *location += packet_number_length as usize;

        let mut associated_data: Vec<u8> =
            packet[start..(*location - packet_number_length as usize)].to_vec();
        associated_data.extend(&packet_number);
        associated_data[0] = first_byte;

        //let packet_payload: Vec<u8> = Vec::new();
        let encrypted_packet_payload: Vec<u8> = packet[*location..(end - 16)].to_vec();
        let authentication_tag: [u8; 16] = packet[(end - 16)..end].try_into().unwrap();

        let reconstructed_packet_number: Vec<u8> = 
            if connection.handshake_packet_numbers.highest_received.is_some() {
                reconstruct_packet_number(
                    connection.handshake_packet_numbers.highest_received.unwrap(),
                    &packet_number
                )
            } else {
                packet_number.clone()
            };

        let packet_payload: Vec<u8> = aead_aes_128_gcm::decrypt(
            &client_handshake_keys.key,
            &client_handshake_keys.iv,
            &reconstructed_packet_number,
            &associated_data,
            &encrypted_packet_payload,
            &(authentication_tag.try_into().unwrap())
        ).unwrap();

        let frames: Vec<Frame> = Frame::parse(&packet_payload).unwrap();

        if !(frames.len() == 1 && matches!(&frames[0], Frame::Ack(_))) {
            connection.handshake_ack_warranted = true;
        }

        if connection.handshake_packet_numbers.highest_received.is_none() ||
            connection.handshake_packet_numbers.highest_received.clone().unwrap() <
                vec_to_u64(&packet_number).unwrap() {
            connection.handshake_packet_numbers.highest_received = Some(vec_to_u64(&packet_number)
                .unwrap());
        }

        push_sorted(
            &mut connection.handshake_packet_numbers.packets_received,
            vec_to_u64(&packet_number).unwrap()
        );

        *location = end;

        let protected_first_byte = packet[0];

        HandshakePacket {
            protected_first_byte,
            first_byte,
            version,
            dc_id_len,
            dc_id,
            sc_id_len,
            sc_id,
            length_bytes_read,
            length,
            packet_number,
            protected_packet_number,
            reconstructed_packet_number,
            packet_payload,
            encrypted_packet_payload,
            authentication_tag,
            associated_data,
            frames,
        }
    }

    pub fn new(connection: &mut Connection, frames_required: HandshakePacketType)
        -> HandshakePacket {
        // THIS IS PROBABLY BAD. SHOULD BE A SMARTER WAY FOR THIS!!!!
        let other: InitialPacket = match connection.packet_history[0].clone() {
            Packet::Initial(i) => i,
            _ => panic!("Handshake packet parsed first, something went wrong")
        };

        let first_byte = 128 + 64 + 32 + 2 + 1;

        let version: [u8; 4] = other.version.clone();

        let dc_id_len: u8 = other.sc_id_len;
        let dc_id: Vec<u8> = other.sc_id.clone();

        let sc_id_len: u8 = other.dc_id_len;
        let sc_id: Vec<u8> = other.dc_id.clone();

        let length_bytes_read: u64 = 4;

        connection.handshake_packet_numbers.highest_sent = Some(
            if connection.handshake_packet_numbers.highest_sent.is_some() {
                connection.handshake_packet_numbers.highest_sent.unwrap() + 1
            } else {
                0
            });
        let packet_number: Vec<u8> = u64_to_vec(
            connection.handshake_packet_numbers.highest_sent.unwrap())[4..8].to_vec();
        let reconstructed_packet_number: Vec<u8> = packet_number.clone();
        let mut frames: Vec<Frame> = Vec::new();

        match frames_required {
            HandshakePacketType::Handshake => {
                frames.push(Frame::Crypto(Crypto::new(
                    connection, HandshakeType::EncryptedExtensions
                )));

                frames.push(Frame::Crypto(Crypto::new(
                    connection, HandshakeType::Certificate
                )));

                frames.push(Frame::Crypto(Crypto::new(
                    connection, HandshakeType::CertificateVerify
                )));

                frames.push(Frame::Crypto(Crypto::new(
                    connection, HandshakeType::Finished
                )));
            }
            HandshakePacketType::Ack => {
                frames.push(Frame::Ack(Ack::new(&connection.handshake_packet_numbers)))
            }
        }

        let mut packet_payload: Vec<u8> = Vec::new();
        for frame in &frames {
            packet_payload.extend(frame.serialize());
        }

        let mut length: u64 = packet_payload.len() as u64;
        length += packet_number.len() as u64;
        length += 16; // auth tag

        let mut associated_data: Vec<u8> = Vec::new();
        associated_data.push(first_byte);
        associated_data.extend(version);
        associated_data.push(dc_id_len);
        associated_data.extend(dc_id.clone());
        associated_data.push(sc_id_len);
        associated_data.extend(sc_id.clone());
        associated_data.extend(encode_variable_length_integer (
            length_bytes_read as usize,
            length
        ).unwrap());
        associated_data.extend(packet_number.clone());

        let server_keys: KeySet =
            connection.quic_key_schedule.server_handshake_keys.clone().unwrap();
        let encrypted_data: Vec<u8> = aead_aes_128_gcm::encrypt(
            &server_keys.key,
            &server_keys.iv,
            &packet_number,
            &associated_data,
            &packet_payload,
        ).unwrap();

        let encrypted_packet_payload: Vec<u8> =
            encrypted_data[0..(encrypted_data.len() - 16)].to_vec();
        let authentication_tag: [u8; 16] =
            encrypted_data[encrypted_data.len() - 16..].try_into().unwrap();

        // header protection
        let sample: [u8; 16] = encrypted_packet_payload[0..16].try_into().unwrap();
        let mask: [u8; 5] = aes_128_ecb::encrypt(
            server_keys.hp.try_into().unwrap(),
            sample)[0..5].try_into().unwrap();

        let protected_first_byte: u8 = first_byte ^ (mask[0] & 0x0f);

        let mut protected_packet_number: Vec<u8> = packet_number.clone();
        for i in 0..packet_number.len() {
            protected_packet_number[i] ^= mask[i + 1];
        }

        HandshakePacket {
            protected_first_byte,
            first_byte,
            version,
            dc_id_len,
            dc_id,
            sc_id_len,
            sc_id,
            length_bytes_read,
            length,
            packet_number,
            protected_packet_number,
            reconstructed_packet_number,
            packet_payload,
            encrypted_packet_payload,
            authentication_tag,
            associated_data,
            frames,
        }
    }
}

impl Serialize for HandshakePacket {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.push(self.protected_first_byte);
        result.extend(self.version);
        result.push(self.dc_id_len);
        result.extend(self.dc_id.clone());
        result.push(self.sc_id_len);
        result.extend(self.sc_id.clone());
        result.extend(encode_variable_length_integer (
            self.length_bytes_read as usize,
            self.length
        ).unwrap());
        result.extend(self.protected_packet_number.clone());
        result.extend(self.encrypted_packet_payload.clone());
        result.extend(self.authentication_tag.clone());

        result
    }
}