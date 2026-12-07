use crate::backend::http3::frames::headers::Header;
use crate::backend::quic::utils::encode_variable_length_integer;
use crate::backend::utils::Serialize;

#[derive(Clone, Debug)]
pub struct Data {
    data: Vec<u8>,
}

impl Serialize for Data {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.extend(encode_variable_length_integer(
            8,
            0x00_00_00_00
        ).unwrap());

        result.extend(encode_variable_length_integer(
            8,
            self.data.len() as u64
        ).unwrap());

        result.extend(&self.data);

        result
    }
}

impl Data {
    pub fn new(data: Vec<u8>) -> Data {
        Data { data }
    }
}