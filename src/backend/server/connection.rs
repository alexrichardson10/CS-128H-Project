use crate::backend::crypto::diffie_hellman::Keys;
use crate::backend::crypto::quic::QuicKeySchedule;
use crate::backend::crypto::tls::TlsKeySchedule;
use crate::backend::quic::frames::Frame;
use crate::backend::quic::frames::crypto::Crypto;
use crate::backend::quic::packets::Packet;
use crate::backend::quic::packets::Packet::{Handshake, Initial, OneRTT};
use crate::backend::quic::packets::handshake::{HandshakePacket, HandshakePacketType};
use crate::backend::quic::packets::initial::InitialPacket;
use crate::backend::quic::utils::ParseError;
use std::collections::{BTreeMap, HashMap};
use bimap::{BiMap};
use crate::backend::quic::frames::stream::Stream;
use crate::backend::quic::packets::one_rtt::{OneRttPacket, OneRttPacketType};
use crate::backend::utils::Serialize;

#[derive(Default)]
pub struct PacketNumbers {
    pub highest_received: Option<u64>,
    pub highest_sent: Option<u64>,
    pub packets_received: Vec<u64>,
    // pub number_to_be_acknowledged: u64,
}

#[derive(Default)]
/// A good deal of this is probably redundant, but I'm saving it anyway for diagnostics
pub struct Connection {
    pub keys: Keys,
    pub tls_key_schedule: TlsKeySchedule,
    pub quic_key_schedule: QuicKeySchedule,

    // probably a better way to store this or way I can get it from what's already here, but
    // I'm tired and this is easy. Too Bad! ;)
    pub legacy_session_id: Vec<u8>,

    pub c_ids: BiMap<u64, Vec<u8>>,
    pub next_cid: u64,

    pub initial_packet_numbers: PacketNumbers,
    pub handshake_packet_numbers: PacketNumbers,
    pub one_rtt_packet_numbers: PacketNumbers,

    pub transcript: Vec<u8>,

    pub pending_crypto_stream: Vec<Crypto>,
    pub pending_streams: HashMap<u64, BTreeMap<u64, Stream>>,
    pub outgoing_streams: Vec<Stream>,

    pub server_control_stream: Option<u64>,
    pub client_control_stream: Option<u64>,
    pub used_streams: Vec<u64>,
    pub stream_data_sent: HashMap<u64, u64>,

    // storing this is DEFINITELY not necessary, but I'm going to do it anyway.
    pub packet_history: Vec<Packet>,

    pub current_state: u8, // a flag to determine what to send next

    pub crypto_offset: usize,

    pub dc_id_len: u8,

    pub initial_ack_warranted: bool,
    pub handshake_ack_warranted: bool,
    pub one_rtt_ack_warranted: bool,
}

impl Connection {
    pub fn new() -> Connection {
        let mut result: Connection = Connection::default();
        result.tls_key_schedule = TlsKeySchedule::new();
        result.crypto_offset = 0;

        result
    }

    /// Parses a packet sent from a client, updates the connection's state accordingly, 
    /// may or may not return a packet to send to client 
    pub fn parse_packet(&mut self, packet: &Vec<u8>)
                        -> Result<(usize, Option<Vec<Vec<u8>>>), ParseError> {
        if packet.is_empty() {
            return Err(ParseError::Empty);
        }

        let mut packets_parsed: usize = 0;
        let mut responses: Vec<Vec<u8>> = Vec::new();
        let mut position: usize = 0;

        'outer_parse: while position < packet.len() {
            if packet[position] & 128 == 128 {
                if packet[position] & 48 == 0 {
                    let parsed_packet: InitialPacket = InitialPacket::from(
                        self,
                        packet,
                        &mut position
                    );

                    let mut frames: Vec<Frame> = parsed_packet.frames.clone();

                    println!("Initial Packet Frames: {:?}", frames);

                    self.packet_history.push(Initial(parsed_packet));
                    Frame::eval(self, &mut frames);

                    let response: Option<Vec<Vec<u8>>> = self.make_response();

                    if response.is_some() {
                        for message in response.unwrap() {
                            responses.push(message);
                        }
                    }

                    packets_parsed += 1;
                    continue 'outer_parse;
                }

                else if packet[position] & 48 == 32 {
                    let parsed_packet: HandshakePacket = HandshakePacket::from(
                        self,
                        packet,
                        &mut position
                    );

                    let mut frames: Vec<Frame> = parsed_packet.frames.clone();

                    println!("Handshake Packet Frames: {:?}", frames);

                    self.packet_history.push(Handshake(parsed_packet));
                    Frame::eval(self, &mut frames);

                    let response: Option<Vec<Vec<u8>>> = self.make_response();

                    if response.is_some() {
                        for message in response.unwrap() {
                            responses.push(message);
                        }
                    }

                    packets_parsed += 1;
                    continue 'outer_parse;
                }
            }

            // short header
            else {
                if packet[position] == 0 {
                    // maybe it's a padding byte?
                    break 'outer_parse;
                }

                if packet[position] & 128 == 0 {
                    let parsed_packet: OneRttPacket = OneRttPacket::from(
                        self,
                        packet,
                        &mut position
                    );

                    let mut frames: Vec<Frame> = parsed_packet.frames.clone();

                    println!("1-RTT Packet Frames: {:?}", frames);

                    self.packet_history.push(OneRTT(parsed_packet));
                    Frame::eval(self, &mut frames);

                    let response: Option<Vec<Vec<u8>>> = self.make_response();

                    if response.is_some() {
                        for message in response.unwrap() {
                            responses.push(message);
                        }
                    }

                    packets_parsed += 1;
                    continue 'outer_parse;
                }
            }
        }

        let ack: Option<Vec<Vec<u8>>> = self.make_ack();
        if ack.is_some() {
            for message in ack.unwrap() {
                responses.push(message);
            }
        }

        if responses.len() == 0 {
            return Ok((packets_parsed, None));
        }

        Ok((packets_parsed, Some(responses)))
    }

    /* pub fn eval_frames(&mut self, frames: &mut Vec<Frame>) {
        Frame::eval(self, frames);
    } */

    pub fn make_response(&mut self) -> Option<Vec<Vec<u8>>> {
        let mut responses: Vec<Vec<u8>> = Vec::new();

        if self.current_state == 3 {
            if matches!(self.packet_history.last().unwrap(), Handshake(_)) {
                let h: &HandshakePacket = match self.packet_history.last().unwrap() {
                    Handshake(h) => h,
                    _ => unreachable!(),
                };

                let mut found_crypto: bool = false;
                for frame in h.frames.clone() {
                    if matches!(frame, Frame::Crypto(c)) {
                        found_crypto = true;
                        break;
                    }
                }

                if found_crypto {
                    responses.push(
                        OneRttPacket::new(self, OneRttPacketType::HandshakeDone).serialize());
                    self.current_state = 4;
                }
            }
        }

        if self.current_state == 1 {

            self.current_state = 2;
            responses.push(InitialPacket::make_response_to(self).serialize());

            self.current_state = 3;
            self.crypto_offset = 0;

            let shared_key: &Vec<u8> = self.keys.shared_secret.as_ref().unwrap();
            self.tls_key_schedule.derive_handshake_secret(
                shared_key,
            );
            self.tls_key_schedule.derive_handshake_traffic_secrets(&self.transcript);

            let tls_key_schedule: &TlsKeySchedule = &self.tls_key_schedule;

            self.quic_key_schedule.generate_handshake_secrets(
                &tls_key_schedule.client_handshake_traffic_secret.as_ref().unwrap(),
                &tls_key_schedule.server_handshake_traffic_secret.as_ref().unwrap(),
            );

            responses.push(HandshakePacket::new(self, HandshakePacketType::Handshake)
                .serialize());

            self.tls_key_schedule.derive_application_traffic_secrets(&self.transcript);
            self.quic_key_schedule.generate_application_secrets(
                self.tls_key_schedule.client_application_traffic_secret_0.as_ref().unwrap(),
                self.tls_key_schedule.server_application_traffic_secret_0.as_ref().unwrap(),
            );

            responses.push(OneRttPacket::new(self, OneRttPacketType::Control).serialize());
        }

        if !self.outgoing_streams.is_empty() {
            responses.push(OneRttPacket::new(self, OneRttPacketType::Responses).serialize());
            self.outgoing_streams.clear();
        }

        if responses.len() == 0 {
            return None;
        }

        Some(responses)
    }

    pub fn make_ack(&mut self) -> Option<Vec<Vec<u8>>> {
        let mut responses: Vec<Vec<u8>> = Vec::new();

        if self.initial_ack_warranted {

        }

        if self.handshake_ack_warranted && self.current_state < 3 {
            responses.push(HandshakePacket::new(self, HandshakePacketType::Ack)
                .serialize());

            self.handshake_ack_warranted = false;
        }

        if self.one_rtt_ack_warranted {
            responses.push(OneRttPacket::new(self, OneRttPacketType::Ack).serialize());
            self.one_rtt_ack_warranted = false;
        }

        if responses.len() == 0 {
            return None;
        }

        Some(responses)
    }
}