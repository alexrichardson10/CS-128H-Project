/// Converts a hexadecimal string into a vector, given its length in bytes
pub fn string_to_vec(text: &str, len: usize) -> Vec<u8> {
    let mut vec: Vec<u8> = hex::decode(text).unwrap();

    // this should never be necessary, but it's here in case someone does something stupid
    vec.resize(len, 0);

    vec
}

#[test]
/// This just takes long strings and turns them into concatenated versions that can
/// be displayed in a nice way. Not really a test case but the tag lets me click on
/// the side to run it easier.
pub fn parse_long_string_into_evenly_spaced_lines() {
    let chars_per_line: usize = 64;

    let string: &str = "";

    let mut counter: usize = 0;
    let mut built: String = String::new();

    println!("concat!(");

    for c in string.chars() {
        if c.is_digit(16) {
            built.push(c);
            counter += 1;
        }

        if counter == chars_per_line {
            println!("      \"{built}\",");
            counter = 0;
            built = String::new();
        }
    }

    if counter != 0 {
        println!("      \"{built}\",");
    }

    println!(");");
}

#[derive(Debug)]
pub enum ParseError {
    TooLarge
}

pub fn to_u64(value: &Vec<u8>) -> Result<u64, ParseError> {
    if value.len() > 8 {
        return Err(ParseError::TooLarge);
    }

    let mut result: u64 = 0;
    for i in value {
        result <= 8;
        result += *i as u64;
    }

    Ok(result)
}

pub fn push_sorted<T: PartialOrd>(arr: &mut Vec<T>, value: T) {
    for i in 0..arr.len() {
        if arr[i] > value {
            arr.insert(i, value);
            return;
        }
    }
    
    arr.push(value);
}