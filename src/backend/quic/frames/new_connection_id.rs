/*
NEW_CONNECTION_ID Frame {
Type (i) = 0x18,
Sequence Number (i),
Retire Prior To (i),
Length (8),
Connection ID (8..160),
Stateless Reset Token (128),
}
*/

use crate::backend::quic::utils::{decode_variable_length_integer, encode_variable_length_integer};
use crate::backend::server::connection::Connection;
use crate::backend::utils::Serialize;

#[derive(Clone, Debug)]
pub struct NewConnectionID {
    sequence_number: u64,
    retire_prior_to: u64,
    cid: Vec<u8>,
    stateless_reset_token: [u8; 16],
}

impl Serialize for NewConnectionID {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.push(0x18);
        result.extend(
            encode_variable_length_integer(8, self.sequence_number).unwrap()
        );
        result.extend(
            encode_variable_length_integer(8, self.retire_prior_to).unwrap()
        );
        result.push(self.cid.len() as u8);
        result.extend(&self.cid);
        result.extend(&self.stateless_reset_token);

        result
    }
}

impl NewConnectionID {
    pub fn from(data: &Vec<u8>, position: &mut usize) -> NewConnectionID {
        *position += 1;

        let (sequence_number_bytes_read, sequence_number) =
            decode_variable_length_integer(&data[*position..].to_vec()).unwrap();
        *position += sequence_number_bytes_read as usize;

        let (retire_prior_to_bytes_read, retire_prior_to) =
            decode_variable_length_integer(&data[*position..].to_vec()).unwrap();
        *position += retire_prior_to_bytes_read as usize;

        let length: usize = data[*position] as usize;
        *position += 1;

        let cid: Vec<u8> = data[*position..(*position + length)].to_vec();
        *position += length;

        let stateless_reset_token: [u8; 16] = data[*position..(*position + 16)]
            .try_into().unwrap();
        *position += 16;

        NewConnectionID {
            sequence_number,
            retire_prior_to,
            cid,
            stateless_reset_token,
        }
    }

    pub fn eval(&self, connection: &mut Connection) {
        let mut numbers_to_remove: Vec<u64> = Vec::new();
        for sequence_number in connection.c_ids.left_values() {
            if *sequence_number < self.retire_prior_to {
                numbers_to_remove.push(*sequence_number);
            }
        }

        for sequence_number in numbers_to_remove {
            connection.c_ids.remove_by_left(&sequence_number);
            println!("CID removed: {:?}", sequence_number);
        }

        connection.c_ids.insert(self.sequence_number, self.cid.clone());
    }
}