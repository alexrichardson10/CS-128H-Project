use crate::backend::server::connection::Connection;
use crate::backend::utils::Serialize;

#[derive(Debug, Clone)]
pub struct Ping {
    // no data, intentional
}

impl Ping {
    pub fn from(_: &Vec<u8>, position: &mut usize) -> Ping {
        *position += 1;

        Ping {}
    }

    pub fn new(_: &mut Connection) -> Ping {
        Ping {}
    }
}

impl Serialize for Ping {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();
        result.push(0x01);

        result
    }
}