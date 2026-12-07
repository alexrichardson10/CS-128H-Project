use crate::backend::quic::packets::handshake::HandshakePacket;
use crate::backend::quic::packets::initial::InitialPacket;
use crate::backend::quic::packets::one_rtt::OneRttPacket;

pub mod initial;

#[cfg(test)]
mod tests;
pub mod handshake;
pub mod one_rtt;

#[derive(Clone, Debug)]
pub enum Packet {
    Initial(InitialPacket),
    Handshake(HandshakePacket),
    OneRTT(OneRttPacket)
}