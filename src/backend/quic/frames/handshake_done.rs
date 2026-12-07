use crate::backend::utils::Serialize;

#[derive(Debug, Clone)]
pub struct HandshakeDone {

}

impl HandshakeDone {
    pub fn new() -> HandshakeDone {
        HandshakeDone {

        }
    }
}

impl Serialize for HandshakeDone {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.push(0x1e);

        result
    }
}