pub mod shared;
pub mod views;
mod backend;
pub mod database;

pub fn init() {
    backend::run();
}
