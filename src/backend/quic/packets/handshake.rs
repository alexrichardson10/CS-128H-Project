/*
Handshake Packet {
Header Form (1) = 1,
Fixed Bit (1) = 1,
Long Packet Type (2) = 2,
Reserved Bits (2),
Packet Number Length (2),
Version (32),
Destination Connection ID Length (8),
Destination Connection ID (0..160),
Source Connection ID Length (8),
Source Connection ID (0..160),
Length (i),
Packet Number (8..32),
Packet Payload (8..),
}
*/
use crate::backend::crypto::{aead_aes_128_gcm, aes_128_ecb};
use crate::backend::crypto::quic::{KeySet, QuicKeySchedule};
use crate::backend::crypto::tls::TlsKeySchedule;
use crate::backend::quic::packets::frames::Frame;
use crate::backend::quic::packets::utils::{decode_variable_length_integer, reconstruct_packet_number};
use crate::backend::server::connection::Connection;

#[derive(Debug, Clone)]
pub struct HandshakePacket {
    protected_first_byte: u8,
    first_byte: u8, // should be 110000XX once protection is removed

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

impl HandshakePacket {
    pub fn from(connection: &mut Connection, packet: &Vec<u8>) -> HandshakePacket {
        let mut location: usize = 0;

        // in order to read the full packet contents the header protection
        // needs to be removed first. we need to sample the first four bytes
        // after the start of the packet number field for this.

        location += 1; // this bypasses the first byte, which is currently protected

        let version: [u8; 4] = packet[location..(location + 4)].try_into().unwrap();
        location += 4;

        let dc_id_len: u8 = packet[location];
        location += 1;
        let dc_id: Vec<u8> = packet[location..(location + dc_id_len as usize)].to_vec();
        location += dc_id_len as usize;

        let sc_id_len: u8 = packet[location];
        location += 1;
        let sc_id: Vec<u8> = packet[location..(location + sc_id_len as usize)].to_vec();
        location += sc_id_len as usize;

        let (length_bytes_read, length) =
            decode_variable_length_integer(&packet[location..].to_vec()).unwrap();
        location += length_bytes_read as usize;
        let end: usize = location + length as usize;

        // location's start is now the beginning of the packet_number field
        let sample: [u8; 16] = packet[(location + 4)..(location + 20)].try_into().unwrap();

        // fun crypto stuff :(
        // must update key schedules with MORE FUN
        let shared_key: &Vec<u8> = connection.keys.shared_secret.as_ref().unwrap();
        connection.tls_key_schedule.derive_handshake_secret(
            shared_key,
        );
        connection.tls_key_schedule.derive_handshake_traffic_secret(&connection.transcript);

        let tls_key_schedule: &TlsKeySchedule = &connection.tls_key_schedule;

        connection.quic_key_schedule.generate_handshake_secrets(
            &tls_key_schedule.client_handshake_traffic_secret.as_ref().unwrap(),
            &tls_key_schedule.server_handshake_traffic_secret.as_ref().unwrap(),
        );

        let quic_key_schedule: &QuicKeySchedule = &connection.quic_key_schedule;

        let client_handshake_keys: KeySet =
            quic_key_schedule.client_handshake_keys.clone().unwrap();

        let mask: [u8; 5] = aes_128_ecb::encrypt(
            client_handshake_keys.hp.try_into().unwrap(),
            sample)[0..5].try_into().unwrap();

        let first_byte: u8 = packet[0] ^ (mask[0] & 0x0f);

        let packet_number_length: u8 = (first_byte & 0x03) + 1;
        let protected_packet_number: Vec<u8> =
            packet[location..(location + packet_number_length as usize)].try_into().unwrap();
        let mut packet_number: Vec<u8> = protected_packet_number.clone();
        for i in 0..packet_number.len() {
            packet_number[i] ^= mask[i + 1];
        }
        location += packet_number_length as usize;

        let mut associated_data: Vec<u8> =
            packet[0..(location - packet_number_length as usize)].to_vec();
        associated_data.extend(&packet_number);
        associated_data[0] = first_byte;

        //let packet_payload: Vec<u8> = Vec::new();
        let encrypted_packet_payload: Vec<u8> = packet[location..(end - 16)].to_vec();
        let authentication_tag: [u8; 16] = packet[(end - 16)..end].try_into().unwrap();

        let reconstructed_packet_number: Vec<u8> = reconstruct_packet_number(&packet_number);

        let packet_payload: Vec<u8> = aead_aes_128_gcm::decrypt(
            &client_handshake_keys.key,
            &client_handshake_keys.iv,
            &reconstructed_packet_number,
            &associated_data,
            &encrypted_packet_payload,
            &(authentication_tag.try_into().unwrap())
        ).unwrap();

        let frames: Vec<Frame> = Frame::parse(&packet_payload).unwrap();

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
}
