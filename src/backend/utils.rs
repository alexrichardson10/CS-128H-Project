// use std::str::{Utf8Error};

/// Converts a hexadecimal string into a vector, given its length in bytes.
/// Only used in test cases so only compiles under test.
#[cfg(test)]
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
    TooLarge,
    //MalformedRequest,
    //Utf8Error(Utf8Error)
}

/// This controls the Serialization for most of the things in the project, meaning I 
/// can serialize variable types a lot faster and without cumbersome match statements 
/// everywhere.
pub trait Serialize {
    fn serialize(&self) -> Vec<u8>;
}

pub fn vec_to_u64(value: &Vec<u8>) -> Result<u64, ParseError> {
    if value.len() > 8 {
        return Err(ParseError::TooLarge);
    }

    let mut result: u64 = 0;
    for i in value {
        result <<= 8;
        result += *i as u64;
    }

    Ok(result)
}

pub fn u64_to_vec(mut value: u64) -> Vec<u8> {
    let mut result: Vec<u8> = Vec::new();

    for _ in 0..8 {
        result.insert(0, (value % 256) as u8);
        value >>= 8;
    }

    result
}

/* pub fn add_one(mut value: Vec<u8>) -> Vec<u8> {
    if value.len() == 0 {
        return Vec::from([1]);
    }

    for i in (0..value.len()).rev() {
        if value[i] == 255 {
            value[i] = 0;
            continue;
        }

        value[i] += 1;
        return value;
    }

    value.insert(0, 1);

    value
} */

pub fn push_sorted<T: PartialOrd>(arr: &mut Vec<T>, value: T) {
    for i in 0..arr.len() {
        if arr[i] > value {
            arr.insert(i, value);
            return;
        }
    }
    
    arr.push(value);
}
/*
pub struct ParsedHttpObject {
    path: String,
    query: String,
    // maybe add later // protocol: String,
    host: String,
    useragent: String,
    accept: String,
}

pub fn parse(request: &Vec<u8>) -> Result<ParsedHttpObject, ParseError> {
    let s: &str = std::str::from_utf8(request)?;
    if s.find("GET ") != Some(0) { return Err(ParseError::MalformedRequest); }
    let path: usize = 4;
    let query: usize = index(s.find("?query="))?;
    let protocol: usize = index(s.find(" HTTP/3"))?;
    let host: usize = index(s.find("\r\nHost: "))?;
    let useragent: usize = index(s.find("\r\nUser-Agent: "))?;
    let accept: usize = index(s.find("\r\nAccept: "))?;
    let pathstr: String = s[path..query].into();
    let querystr: String = s[query+7..protocol].into();
    let hoststr: String = s[host+8..useragent].into();
    let useragentstr: String = s[useragent+14..accept].into();
    let acceptstr: String = s[accept+10..].into();
    Ok(ParsedHttpObject{path: pathstr, query: querystr, host: hoststr, useragent: useragentstr, accept: acceptstr})
}

fn index(num: Option<usize>) -> Result<usize, ParseError> {
    match num {
        None => Err(ParseError::MalformedRequest),
        Some(num) => Ok(num),
    }
}

impl From<Utf8Error> for ParseError {
    fn from(value: Utf8Error) -> Self {
        ParseError::Utf8Error(value)
    }
} */