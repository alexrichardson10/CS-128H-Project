use crate::backend::quic::packets::Packet;
use crate::backend::quic::utils::{find_matching_connection, ParseError};
use crate::backend::server::connection::Connection;
use std::net::UdpSocket;

pub mod connection;

#[derive(Debug)]
pub enum PacketParseError {
    BadDcId,
    ParseError,
}

pub struct Server {
    connections: Vec<Connection>,
}

impl Server {
    pub fn new() -> Server {
        let connections: Vec<Connection> = Vec::new();

        Server {
            connections
        }
    }

    pub fn parse_packet(&mut self, packet: &Vec<u8>)
        -> Result<(Vec<Packet>, Option<Vec<Vec<u8>>>), PacketParseError> {
        let lookup_result: Option<&mut Connection> =
            find_matching_connection(&mut self.connections, packet);

        /*let dc_id: Result<Vec<u8>, ParseError> = extract_dc_id(&packet);
        if dc_id.is_err() {
            return Err(PacketParseError::BadDcId);
        }
        let dc_id: Vec<u8> = dc_id.unwrap();

        let corresponding_connection: Option<&mut Connection> = self.get_connection(dc_id);*/
        let connection: &mut Connection;

        if lookup_result.is_some() {
            connection = lookup_result.unwrap();
        } else {
            self.connections.push(Connection::new());
            connection = self.connections.last_mut().unwrap();
        }

        let result: Result<(usize, Option<Vec<Vec<u8>>>), ParseError> =
            connection.parse_packet(&packet);

        if result.is_ok() {
            let (packets_parsed, responses) = result.unwrap();

            return Ok((
                connection.packet_history[(connection.packet_history.len() - packets_parsed)..]
                    .to_vec(),
                responses
            ));
        }

        Err(PacketParseError::ParseError)
    }

    pub fn get_connection(&mut self, dc_id: Vec<u8>) -> Option<&mut Connection> {
        for connection in self.connections.iter_mut() {
            if connection.c_ids.contains_right(&dc_id) {
                // println!("Connection found with dc_id {dc_id:?}");
                return Some(connection);
            }
        }

        None
    }

    pub fn start(&mut self) {
        let mut server: Server = Server::new();
        let socket: UdpSocket = UdpSocket::bind("127.0.0.1:12345").unwrap();

        println!("Listening on {}", socket.local_addr().unwrap());

        loop {
            // have to define a maximum size for the buffer
            let mut buf: [u8; 1500] = [0; 1500];
            let (amt, src) = socket.recv_from(&mut buf).unwrap();

            println!();
            println!(" ////////////////////////////// NEW PACKET //////////////////////////////");

            println!("amt: {}, src: {}", amt, src);
            // println!("buf: {:?}", buf);


            let packet: Vec<u8> = buf[0..amt].to_vec();

            let (packets, response) = server.parse_packet(&packet).unwrap();

            for packet in packets {
                match packet {
                    Packet::Initial(initial) => {
                        println!("Initial");
                        println!("Packet Number: {:?}", initial.reconstructed_packet_number);
                        //println!("Frames: {:?}", initial.frames);
                    }

                    Packet::Handshake(handshake) => {
                        println!("Handshake");
                        println!("Packet Number: {:?}", handshake.reconstructed_packet_number);
                        //println!("Frames: {:?}", handshake.frames);
                    }
                    
                    Packet::OneRTT(one_rtt) => {
                        println!("OneRTT");
                        println!("Packet Number: {:?}", one_rtt.reconstructed_packet_number);
                    }
                }
            }

            if response.is_some() {
                // println!("Response: {:?}", response.clone().unwrap());

                let responses: Vec<Vec<u8>> = response.unwrap();

                for response in responses {
                    let bytes_sent = socket.send_to(&response, src);
                    println!("bytes_sent: {}", bytes_sent.unwrap());
                }
            }

            // println!("parsed_packet: {:?}", parsed_packet);
        }
    }
}