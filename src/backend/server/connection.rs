use std::collections::HashSet;
use crate::backend::crypto::diffie_hellman::Keys;
use crate::backend::crypto::quic::QuicKeySchedule;
use crate::backend::crypto::tls::TlsKeySchedule;
use crate::backend::quic::packets::frames::crypto::{Crypto, CryptoData};
use crate::backend::quic::packets::frames::Frame;
use crate::backend::quic::packets::handshake::HandshakePacket;
use crate::backend::quic::packets::initial::InitialPacket;
use crate::backend::quic::packets::Packet;
use crate::backend::quic::packets::Packet::{Initial, Handshake};
use crate::backend::quic::packets::utils::ParseError;

#[derive(Default)]
pub struct PacketNumbers {
    pub highest_received: Option<u64>,
    pub highest_sent: Option<u64>,
    pub packets_received: Vec<u64>,
    pub number_to_be_acknowledged: u64,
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

    pub dc_ids: HashSet<Vec<u8>>,

    pub packet_numbers: PacketNumbers,

    pub transcript: Vec<u8>,

    pub pending_crypto_stream: Vec<Crypto>,
    // pub pending_streams: Vec<>,

    // storing this is DEFINITELY not necessary, but I'm going to do it anyway.
    pub packet_history: Vec<Packet>,
    
    pub current_state: u8, // a flag to determine what to send next
}

impl Connection {
    pub fn new() -> Connection {
        let mut result: Connection = Connection::default();
        result.tls_key_schedule = TlsKeySchedule::new();

        result
    }

    /// Parses a packet sent from a client, updates the connection's state accordingly, 
    /// may or may not return a packet to send to client 
    pub fn parse_packet(&mut self, packet: &Vec<u8>) -> Result<Option<Vec<u8>>, ParseError> {
        if packet.is_empty() {
            return Err(ParseError::Empty);
        }

        // Long header branch
        if packet[0] & 128 == 128 {
            // Initial packet branch
            if packet[0] & 48 == 0 {
                let parsed_packet: InitialPacket = InitialPacket::from(self, packet);
                let mut frames: Vec<Frame> = parsed_packet.frames.clone();
                self.packet_history.push(Initial(parsed_packet));
                Frame::eval(self, &mut frames);
                
                if self.current_state == 1 {
                    return Ok(Some(self.make_response().unwrap()));
                }

                return Ok(None);
            }

            // Handshake packet branch
            if packet[0] & 48 == 32 {
                let parsed_packet: HandshakePacket = HandshakePacket::from(self, packet);
                let mut frames: Vec<Frame> = parsed_packet.frames.clone();
                println!("HANDSHAKE PACKET PARSED");
                println!("FRAMES: {:?}", frames);
                self.packet_history.push(Handshake(parsed_packet));
                Frame::eval(self, &mut frames);

                // something state here to send response;

                return Ok(None);
            }

            todo!()
        }

        // Short header branch
        else {
            todo!()
        }
    }

    pub fn eval_frames(&mut self, frames: &mut Vec<Frame>) {
        Frame::eval(self, frames);
    }
    
    pub fn make_response(&mut self) -> Option<Vec<u8>> {
        if self.current_state == 0 {
            return None;
        }
        
        if self.current_state == 1 {
            self.current_state = 2;
            return Some(InitialPacket::make_response_to(self).serialize());    
        }
        
        None
    }
}