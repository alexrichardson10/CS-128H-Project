use crate::backend::server::connection::Connection;

pub mod qpack;
pub mod frames;

pub fn parse_stream(connection: &mut Connection, data: &Vec<u8>) {
    
}