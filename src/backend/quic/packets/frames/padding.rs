use crate::backend::utils::Serialize;

#[derive(Debug, Clone)]
/// The decision was made to coalesce multiple padding frames into one longer one.
/// This shouldn't have much of an impact other than making it easier to store.
pub struct Padding {
    pub count: usize,
}

impl Padding {
    pub fn from(data: &Vec<u8>, position: &mut usize) -> Padding {
        let mut count: usize = 0;

        while *position < data.len() {
            if data[*position] == 0x00 {
                count += 1;
                *position += 1;
            } else {
                break
            };
        }

        Padding {
            count
        }
    }

    pub fn new(count: usize) -> Padding {
        Padding {
            count
        }
    }
}

impl Serialize for Padding {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        for _ in 0..self.count {
            result.push(0x00);
        }

        result
    }
}