pub mod settings;
pub mod headers;
pub mod data;

use crate::backend::http3::frames::settings::Settings;
use crate::backend::quic::utils::decode_variable_length_integer;
use crate::backend::server::connection::Connection;
use crate::backend::utils::{Serialize};

#[derive(Debug)]
pub enum ParseError {
    ProtocolViolation
}

#[derive(Clone, Debug)]
pub struct Unimplemented {
    value: Vec<u8>
}

impl Serialize for Unimplemented {
    fn serialize(&self) -> Vec<u8> {
        Vec::from(self.value.clone())
    }
}

impl Unimplemented {
    pub fn from(data: &[u8]) -> Unimplemented {
        Unimplemented {
            value: data.to_vec(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Frame {
    Settings(Settings),
    Unimplemented(Unimplemented),
}

impl Frame {
    pub fn parse(data: &Vec<u8>) -> Result<Vec<Frame>, ParseError> {
        if data.len() == 0 {
            return Err(ParseError::ProtocolViolation)
        }

        let mut result: Vec<Frame> = Vec::new();
        let mut position: usize = 0;

        while position < data.len() {
            let (frame_type_bytes_read, frame_type) = decode_variable_length_integer(
                &data[position..].to_vec()
            ).unwrap();
            position += frame_type_bytes_read as usize;

            let (length_bytes_read, length) = decode_variable_length_integer(
                &data[position..].to_vec()
            ).unwrap();
            position += length_bytes_read as usize;

            let frame: &[u8] = &data[position..(position + length as usize)];
            position += length as usize;

            println!("Frame position: {}", position);
            println!("Frame type: {:02x}", frame_type);

            result.push(
                match frame_type {
                    0x00_00_00_04 => Frame::Settings(Settings::from(frame)),
                    _ => Frame::Unimplemented(Unimplemented::from(frame))
                }
            );
        }

        Ok(result)
    }

    pub fn eval(connection: &mut Connection, frames: &mut Vec<Frame>) {
        for frame in frames {
            match frame {
                Frame::Settings(s) => {
                    s.eval(connection)
                }
                Frame::Unimplemented(_) => {
                    continue
                },
            }
        }
    }
}

impl Serialize for Frame {
    fn serialize(&self) -> Vec<u8> {
        match self {
            Frame::Settings(s) => s.serialize(),
            Frame::Unimplemented(u) => u.serialize(),
        }
    }
}