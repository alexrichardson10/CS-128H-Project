use std::collections::{BTreeMap, HashMap, HashSet};
use crate::backend::quic::frames::ack::Ack;
use crate::backend::quic::frames::crypto::Crypto;
use crate::backend::quic::frames::handshake_done::HandshakeDone;
use crate::backend::quic::frames::new_connection_id::NewConnectionID;
use crate::backend::quic::frames::padding::Padding;
use crate::backend::quic::frames::ping::Ping;
use crate::backend::quic::frames::stream::Stream;
use crate::backend::server::connection::Connection;
use crate::backend::utils::{push_sorted, Serialize};

pub mod crypto;
pub mod padding;
pub mod ack;
pub mod ping;
pub mod new_connection_id;
pub mod stream;
pub mod handshake_done;

#[derive(Debug)]
pub enum ParseError {
    ProtocolViolation
}

#[derive(Clone, Debug)]
pub struct Unimplemented {
    value: u8,
}

impl Serialize for Unimplemented {
    fn serialize(&self) -> Vec<u8> {
        Vec::from([self.value])
    }
}

impl Unimplemented {
    pub fn from(data: &Vec<u8>, position: &mut usize) -> Unimplemented {
        *position += 1;

        Unimplemented {
            value: data[*position - 1],
        }
    }
}

#[derive(Debug, Clone)]
pub enum Frame {
    Crypto(Crypto),
    Padding(Padding),
    Ack(Ack),
    Ping(Ping),
    Unimplemented(Unimplemented),
    NewConnectionID(NewConnectionID),
    Stream(Stream),
    HandshakeDone(HandshakeDone),
}

impl Frame {
    pub fn parse(data: &Vec<u8>) -> Result<Vec<Frame>, ParseError> {
        if data.len() == 0 {
            return Err(ParseError::ProtocolViolation)
        }

        let mut result: Vec<Frame> = Vec::new();
        let mut position: usize = 0;

        while position < data.len() {
            println!("Frame position: {}", position);
            println!("Frame type: {:02x}", data[position]);

            result.push(
                match data[position] {
                    0x00 => Frame::Padding(Padding::from(data, &mut position)),
                    0x01 => Frame::Ping(Ping::from(data, &mut position)),
                    0x02 | 0x03 => Frame::Ack(Ack::from(data, &mut position)),
                    0x06 => Frame::Crypto(Crypto::from(data, &mut position)),
                    0x08 | 0x09 | 0x0a | 0x0b | 0x0c | 0x0d | 0x0e | 0x0f =>
                        Frame::Stream(Stream::from(data, &mut position)),
                    0x18 => Frame::NewConnectionID(NewConnectionID::from(data, &mut position)),

                    _ => Frame::Unimplemented(Unimplemented::from(data, &mut position))
                }
            );
        }

        Ok(result)
    }

    pub fn eval(connection: &mut Connection, frames: &mut Vec<Frame>) {
        let mut cryptos_found: bool = false;
        let mut streams_found: HashSet<u64> = HashSet::new();

        for frame in frames {
            match frame {
                Frame::Crypto(c) => {
                    connection.pending_crypto_stream.push(c.clone());
                    cryptos_found = true;
                },
                Frame::NewConnectionID(n) => {
                    n.eval(connection);
                }
                Frame::Stream(s) => {
                    let pending_streams: &mut HashMap<u64, BTreeMap<u64, Stream>> =
                        &mut connection.pending_streams;

                    if pending_streams.contains_key(&s.stream_id) {
                        pending_streams.get_mut(&s.stream_id).unwrap().insert(
                            s.offset, 
                            s.clone()
                        );
                    }

                    else {
                        pending_streams.insert(
                            s.stream_id, 
                            BTreeMap::from([(s.offset, s.clone())])
                        );
                    }

                    streams_found.insert(s.stream_id);
                }
                // choosing to ignore the contents of these frames, much easier 
                Frame::Padding(_) => {
                    continue
                }
                Frame::Ack(_) => {
                    continue
                },
                Frame::Ping(_) => {
                    continue // todo!() this is bad, need to do things
                }
                Frame::Unimplemented(_) => {
                    continue
                },
                Frame::HandshakeDone(_) => {}
            }

            Stream::eval(connection, &mut streams_found);
        }

        if cryptos_found {
            Crypto::parse(connection);
        }
        
        // this should clear here but the compiler gets angry
    }
}

impl Serialize for Frame {
    fn serialize(&self) -> Vec<u8> {
        match self {
            Frame::Crypto(c) => c.serialize(),
            Frame::Ack(a) => a.serialize(),
            Frame::Padding(p) => p.serialize(),
            Frame::Ping(p) => p.serialize(),
            Frame::NewConnectionID(n) => n.serialize(),
            Frame::Unimplemented(u) => u.serialize(),
            Frame::Stream(s) => s.serialize(),
            Frame::HandshakeDone(h) => h.serialize(),
        }
    }
}