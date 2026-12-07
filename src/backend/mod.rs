pub mod crypto;
pub mod quic;
pub mod utils;
pub mod server;
pub mod http3;

pub fn run() {
    let mut server = server::Server::new();
    server.start();
}