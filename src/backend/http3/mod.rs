use crate::backend::http3::frames::data::Data;
use crate::backend::http3::frames::headers::Headers;
use crate::backend::server::connection::Connection;
use crate::backend::utils::Serialize;

pub mod qpack;
pub mod frames;

/// Returns either None, indicating a lack of available data to return, or Some Vec<u8>,
/// the serialized version of data to be returned to the client.
pub fn parse_stream(data: &Vec<u8>) -> Option<Vec<u8>> {
    let data: &str = "<!DOCTYPE html><html><head><title>I'm A Teapot!</title></head><body>Short and Stout!</body></html>";

    let mut result: Vec<u8> = Vec::new();

    result.extend(Headers::new(data.len() as u64).serialize());
    result.extend(Data::new(data.as_bytes().to_vec()).serialize());

    Some(result)
}