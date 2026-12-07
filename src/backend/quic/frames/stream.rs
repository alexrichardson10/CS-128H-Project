/*
STREAM Frame {
Type (i) = 0x08..0x0f,
Stream ID (i),
[Offset (i)],
[Length (i)],
Stream Data (..),
}
 */
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use crate::backend::http3;
use crate::backend::http3::frames::Frame;
use crate::backend::http3::frames::settings::Settings;
use crate::backend::quic::frames::padding::Padding;
use crate::backend::quic::utils::{decode_variable_length_integer, encode_variable_length_integer};
use crate::backend::server::connection::Connection;
use crate::backend::utils::Serialize;

#[derive(Clone, Debug)]
pub struct Stream {
    pub stream_id: u64,
    pub offset: u64,
    fin: bool,
    stream_data: Vec<u8>,
}

pub enum StreamType {
    Control,
    Encoder,
    Decoder,
    Request,
}

impl Serialize for Stream {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.push(0x08 +
            if self.offset == 0 { 0x00 } else { 0x04 } +
            0x02 +
            if self.fin { 0x01 } else { 0x00 }
        );

        result.extend(encode_variable_length_integer(
            8, self.stream_id,
        ).unwrap());

        if self.offset != 0 {
            result.extend(encode_variable_length_integer(
                8, self.offset
            ).unwrap());
        }

        result.extend(encode_variable_length_integer(
            8, self.stream_data.len() as u64
        ).unwrap());

        result.extend(&self.stream_data);

        result
    }
}

impl Stream {
    pub fn from(data: &Vec<u8>, position: &mut usize) -> Stream {
        let offset_exists: bool = if data[*position] & 0x04 == 0x00 { false } else { true };
        let length_exists: bool = if data[*position] & 0x02 == 0x00 { false } else { true };
        let fin: bool = if data[*position] & 0x01 == 0x00 { false } else { true };
        *position += 1;

        let (stream_id_bytes_read, stream_id) =
            decode_variable_length_integer(&data[*position..].to_vec()).unwrap();
        *position += stream_id_bytes_read as usize;

        let (offset_bytes, offset) = if offset_exists {
            decode_variable_length_integer(&data[*position..].to_vec()).unwrap()
        } else {
            (0, 0)
        };
        *position += offset_bytes as usize;

        let (length_bytes_read, length) = if length_exists {
            decode_variable_length_integer(&data[*position..].to_vec()).unwrap()
        } else {
            (0, (data.len() - *position) as u64)
        };
        *position += length_bytes_read as usize;

        let stream_data: Vec<u8> = data[*position..(*position + length as usize)].to_vec();
        *position += length as usize;

        Stream {
            stream_id,
            offset,
            fin,
            stream_data,
        }
    }

    /// Does not account for retransmissions, overlapping, etc. Very bad, will fix never.
    /// TODO! separate parsing for control, encoder, decoder streams
    pub fn eval(connection: &mut Connection, streams_found: &mut HashSet<u64>) {
        let pending_streams: &mut HashMap<u64, BTreeMap<u64, Stream>> = &mut connection.pending_streams;
        let mut streams_to_remove: Vec<u64> = Vec::new();

        for (id, stream) in pending_streams.iter_mut() {
            if streams_found.contains(id) {
                let mut total_length: usize = 0;
                let mut fin: bool = false;

                'a: for s in stream.values() {
                    if s.offset == total_length as u64 {
                        total_length += s.stream_data.len();

                        if s.fin {
                            fin = true;
                        }
                    } else {
                        break 'a;
                    }
                }

                if fin {
                    let mut data: Vec<u8> = Vec::with_capacity(total_length);

                    for s in stream.values_mut() {
                        data.append(&mut s.stream_data);
                    }

                    println!("Stream {:x} data, {:?}", id, data);

                    let parse_result: Option<Vec<u8>> = http3::parse_stream(&data);

                    if parse_result.is_some() {
                        connection.outgoing_streams.push(Stream {
                            stream_id: id.clone(),
                            offset: 0,
                            fin: true,
                            stream_data: parse_result.unwrap()
                        });
                    }

                    streams_to_remove.push(*id);
                }
            }
        }

        for stream_id in streams_to_remove {
            connection.pending_streams.remove(&stream_id);
        }
    }

    pub fn new(connection: &mut Connection, stream_type: StreamType) -> Stream {
        match stream_type {
            StreamType::Control => {
                if connection.server_control_stream.is_none() {
                    connection.server_control_stream = Some(0x03);
                    connection.used_streams.push(0x03);
                    connection.stream_data_sent.insert(0x03, 0x00);
                }

                let stream_id: u64 = connection.server_control_stream.unwrap();
                let offset: u64 = connection.stream_data_sent.get(&stream_id).unwrap().clone();
                let fin: bool = false;

                let mut stream_data: Vec<u8> = Vec::new();

                if offset == 0 {
                    stream_data.push(0x00);
                }

                stream_data.append(&mut Frame::Settings(Settings::new(connection))
                    .serialize());

                *connection.stream_data_sent.get_mut(&stream_id).unwrap()
                    += stream_data.len() as u64;

                Stream {
                    stream_id,
                    offset,
                    fin,
                    stream_data
                }
            },
            _ => unimplemented!(),
        }
    }
}