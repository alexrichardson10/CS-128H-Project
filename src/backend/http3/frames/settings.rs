use crate::backend::quic::utils::encode_variable_length_integer;
use crate::backend::server::connection::Connection;
use crate::backend::utils::Serialize;

#[derive(Clone, Debug)]
pub struct Settings {
    data: Vec<u8>,
}

impl Serialize for Settings {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.extend(encode_variable_length_integer(
            8,
            0x00_00_00_04
        ).unwrap());

        result.extend(encode_variable_length_integer(
            8,
            self.data.len() as u64
        ).unwrap());

        result.extend(&self.data);

        result
    }
}

impl Settings {
    pub fn from(data: &[u8]) -> Settings {
        Settings {
            data: data.to_vec(),
        }
    }

    pub fn eval(&self, _: &mut Connection) {
        return
    }

    pub fn new(_: &mut Connection) -> Settings {
        let data: Vec<u8> = Vec::from([0x01, 0x00, 0x07, 0x00]);

        Settings {
            data
        }
    }
}