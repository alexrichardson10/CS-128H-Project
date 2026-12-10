/*
1-RTT Packet {
Header Form (1) = 0, 128
Fixed Bit (1) = 1, 64
Spin Bit (1), 32
Reserved Bits (2), 16 8
Key Phase (1),
Packet Number Length (2),
Destination Connection ID (0..160),
Packet Number (8..32),
Packet Payload (8..),
}
*/
use crate::backend::crypto::{aead_aes_128_gcm, aes_128_ecb};
use crate::backend::crypto::quic::{KeySet, QuicKeySchedule};
use crate::backend::quic::frames::ack::Ack;
use crate::backend::quic::frames::crypto::{Crypto, HandshakeType};
use crate::backend::quic::frames::Frame;
use crate::backend::quic::frames::handshake_done::HandshakeDone;
use crate::backend::quic::frames::padding::Padding;
use crate::backend::quic::frames::stream::{Stream, StreamType};
use crate::backend::quic::packets::initial::InitialPacket;
use crate::backend::quic::packets::Packet;
use crate::backend::quic::utils::{encode_variable_length_integer, reconstruct_packet_number};
use crate::backend::server::connection::Connection;
use crate::backend::utils::{u64_to_vec, Serialize, vec_to_u64, push_sorted};

pub enum OneRttPacketType {
    Control,
    Responses,
    Ack,
    HandshakeDone,
}

#[derive(Clone, Debug)]
pub struct OneRttPacket {
    protected_first_byte: u8,
    first_byte: u8,

    dc_id: Vec<u8>,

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

impl OneRttPacket {
    pub fn from(connection: &mut Connection, packet: &Vec<u8>, location: &mut usize)
                -> OneRttPacket {
        let start: usize = *location;
        *location += 1; // this bypasses the first byte, which is currently protected

        let dc_id: Vec<u8> = packet[*location..(*location + connection.dc_id_len  as usize)]
            .to_vec();
        *location += connection.dc_id_len as usize;

        let sample: [u8; 16] = packet[(*location + 4)..(*location + 20)].try_into().unwrap();

        let quic_key_schedule: &QuicKeySchedule = &connection.quic_key_schedule;

        let client_application_keys: KeySet =
            quic_key_schedule.client_application_keys.clone().unwrap();

        let mask: [u8; 5] = aes_128_ecb::encrypt(
            client_application_keys.hp.try_into().unwrap(),
            sample)[0..5].try_into().unwrap();

        let first_byte: u8 = packet[start] ^ (mask[0] & 0x1f);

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
        let encrypted_packet_payload: Vec<u8> = packet[*location..(packet.len() - 16)].to_vec();
        let authentication_tag: [u8; 16] = packet[(packet.len() - 16)..].try_into().unwrap();

        let reconstructed_packet_number: Vec<u8> =
            if connection.one_rtt_packet_numbers.highest_received.is_some() {
                reconstruct_packet_number(
                    connection.one_rtt_packet_numbers.highest_received.unwrap(),
                    &packet_number
                )
            } else {
                packet_number.clone()
            };

        let packet_payload: Vec<u8> = aead_aes_128_gcm::decrypt(
            &client_application_keys.key,
            &client_application_keys.iv,
            &reconstructed_packet_number,
            &associated_data,
            &encrypted_packet_payload,
            &(authentication_tag.try_into().unwrap())
        ).unwrap();

        let frames: Vec<Frame> = Frame::parse(&packet_payload).unwrap();

        *location = packet.len();

        let protected_first_byte = packet[0];
        if !(frames.len() == 1 && matches!(&frames[0], Frame::Ack(_))) {
            connection.one_rtt_ack_warranted = true;
        }
        if connection.one_rtt_packet_numbers.highest_received.is_none() ||
            connection.one_rtt_packet_numbers.highest_received.clone().unwrap() <
                vec_to_u64(&packet_number).unwrap() {
            connection.one_rtt_packet_numbers.highest_received = Some(vec_to_u64(&packet_number)
                .unwrap());
        }

        push_sorted(
            &mut connection.one_rtt_packet_numbers.packets_received,
            vec_to_u64(&packet_number).unwrap()
        );


        OneRttPacket {
            protected_first_byte,
            first_byte,

            dc_id,

            protected_packet_number,
            packet_number,
            reconstructed_packet_number,

            encrypted_packet_payload,
            packet_payload,

            authentication_tag,
            associated_data,

            frames,
        }
    }

    pub fn new(connection: &mut Connection, frames_required: OneRttPacketType) -> OneRttPacket {
        // THIS IS PROBABLY BAD. SHOULD BE A SMARTER WAY FOR THIS!!!!
        let other: InitialPacket = match connection.packet_history[0].clone() {
            Packet::Initial(i) => i,
            _ => panic!("Handshake packet parsed first, something went wrong")
        };

        let first_byte: u8 = 64 + 2 + 1;

        let dc_id: Vec<u8> = other.sc_id.clone();

        connection.one_rtt_packet_numbers.highest_sent = Some(
            if connection.one_rtt_packet_numbers.highest_sent.is_some() {
                connection.one_rtt_packet_numbers.highest_sent.unwrap() + 1
            } else {
                0
            });
        let packet_number: Vec<u8> = u64_to_vec(
            connection.one_rtt_packet_numbers.highest_sent.unwrap())[4..8].to_vec();
        let reconstructed_packet_number: Vec<u8> = packet_number.clone();

        let mut frames: Vec<Frame> = Vec::new();

        match frames_required {
            OneRttPacketType::Control => {
                frames.push(Frame::Stream(Stream::new(connection, StreamType::Control)));
            }
            OneRttPacketType::Responses => {
                for response in connection.outgoing_streams.to_owned() {
                    frames.push(Frame::Stream(response));
                }
            }
            OneRttPacketType::Ack => {
                frames.push(Frame::Ack(Ack::new(&connection.one_rtt_packet_numbers)));
            }
            OneRttPacketType::HandshakeDone => {
                frames.push(Frame::HandshakeDone(HandshakeDone::new()));
                frames.push(Frame::Padding(Padding::new(15)));
            }
        }

        let mut packet_payload: Vec<u8> = Vec::new();
        for frame in &frames {
            packet_payload.extend(frame.serialize());
        }

        let mut associated_data: Vec<u8> = Vec::new();
        associated_data.push(first_byte);
        associated_data.extend(dc_id.clone());
        associated_data.extend(packet_number.clone());

        let server_keys: KeySet =
            connection.quic_key_schedule.server_application_keys.clone().unwrap();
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

        let protected_first_byte: u8 = first_byte ^ (mask[0] & 0x1f);

        let mut protected_packet_number: Vec<u8> = packet_number.clone();
        for i in 0..packet_number.len() {
            protected_packet_number[i] ^= mask[i + 1];
        }

        OneRttPacket {
            protected_first_byte,
            first_byte,

            dc_id,

            protected_packet_number,
            packet_number,
            reconstructed_packet_number,

            encrypted_packet_payload,
            packet_payload,

            authentication_tag,
            associated_data,

            frames
        }
    }
}

impl Serialize for OneRttPacket {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.push(self.protected_first_byte);
        result.extend(self.dc_id.clone());
        result.extend(self.protected_packet_number.clone());
        result.extend(self.encrypted_packet_payload.clone());
        result.extend(self.authentication_tag.clone());

        result
    }
}

