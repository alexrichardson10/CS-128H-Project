pub mod shared;
pub mod views;
mod backend;

pub fn init() {
    backend::run();
}