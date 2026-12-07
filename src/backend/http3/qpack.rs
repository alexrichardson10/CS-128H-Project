use crate::backend::server::connection::Connection;

/// Takes a connection and a single compressed header as parameters and returns the decompressed
/// version of that header.
pub fn unpack(connection: &mut Connection, header: &Vec<u8>) -> Vec<u8> {
    todo!()
}