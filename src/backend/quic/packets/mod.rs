use crate::backend::quic::packets::handshake::HandshakePacket;
use crate::backend::quic::packets::initial::InitialPacket;

pub mod initial;
pub mod utils;

#[cfg(test)]
mod tests;
pub mod frames;
pub mod handshake;

#[derive(Clone, Debug)]
pub enum Packet {
    Initial(InitialPacket),
    Handshake(HandshakePacket)
}