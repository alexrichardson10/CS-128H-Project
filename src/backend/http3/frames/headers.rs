/*
HEADERS Frame {
  Type (i) = 0x01,
  Length (i),
  Encoded Field Section (..),
}
 */

use crate::backend::quic::utils::encode_variable_length_integer;
use crate::backend::server::connection::Connection;
use crate::backend::utils::Serialize;

#[derive(Clone, Debug)]
pub struct Headers {
    required_insert_count: u64,
    delta_base: u64,
    headers: Vec<Header>
}

#[derive(Clone, Debug)]
pub struct Header {
    name: String,
    value: String,
}

#[test]
fn test_header() {
    let header: Header = Header::new("short", "blah");

    for x in header.serialize() {
        print!("{:08b} ", x );
    } println!();

    let header: Header = Header::new("not a short header", "blah");

    for x in header.serialize() {
        print!("{:08b} ", x );
    } println!();
}

impl Serialize for Header {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        let name_len: usize = self.name.len();
        let mut name_capacity: usize = 1;
        let mut name_bits_req: usize = 1;

        while name_capacity <= name_len {
            name_capacity = (name_capacity << 1) + 1;
            name_bits_req += 1;
        }

        if name_bits_req <= 3 {
            result.push(0 + 0 + 32 + 0 + 0 + name_len as u8);
        } else {
            result.push(0 + 0 + 32 + 0 + 0 + 4 + 2 + 1);

            let mut len: usize = name_len - 7;
            while len > 127 {
                result.push(128 + (len & 127) as u8);
                len >>= 7;
            }

            result.push(len as u8);
        }

        result.extend(self.name.as_bytes());

        let value_len: usize = self.value.len();
        let mut value_capacity: usize = 1;
        let mut value_bits_req: usize = 1;

        while value_capacity <= value_len {
            value_capacity = (value_capacity << 1) + 1;
            value_bits_req += 1;
        }

        if value_bits_req <= 7 {
            result.push(value_len as u8);
        } else {
            result.push(127);

            let mut len: usize = value_len - 127;
            while len > 127 {
                result.push(128 + (len & 127) as u8);
                len >>= 7;
            }

            result.push(len as u8);
        }

        result.extend(self.value.as_bytes());


        result
    }
}

impl Serialize for Headers {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.extend(encode_variable_length_integer(
            8,
            0x00_00_00_01
        ).unwrap());

        let mut serialized_headers: Vec<u8> = Vec::new();
        for header in &self.headers {
            serialized_headers.append(&mut header.serialize());
        }

        result.extend(encode_variable_length_integer(
            8,
            2 + serialized_headers.len() as u64
        ).unwrap());


        /*result.extend(encode_variable_length_integer(
            8,
            self.required_insert_count
        ).unwrap());

        result.extend(encode_variable_length_integer(
            8,
            self.delta_base
        ).unwrap());*/

        result.extend([0x00, 0x00]);    

        result.append(&mut serialized_headers);

        result
    }
}

impl Header {
    pub fn new(name: &str, value: &str) -> Header {
        Header {
            name: String::from(name),
            value: String::from(value)
        }
    }
}

impl Headers {
    /// TODO!() actually parse, don't really care about it for now.
    pub fn from(data: &[u8]) -> Headers {
        Headers {
            required_insert_count: 0,
            delta_base: 0,
            headers: Vec::new()
        }
    }

    pub fn eval(&self, _: &mut Connection) {
        return
    }

    pub fn new(length: u64) -> Headers {
        let required_insert_count: u64 = 0;
        let delta_base: u64 = 0;

        let mut headers: Vec<Header> = Vec::new();
        headers.push(Header::new(":status", "200"));
        headers.push(Header::new("content-type", "text/html; charset=utf-8"));
        headers.push(Header::new("content-length", &*length.to_string()));

        Headers {
            required_insert_count,
            delta_base,
            headers
        }
    }
}