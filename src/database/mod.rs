
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::fs::{File, OpenOptions};
use std::str::FromStr;
use std::sync::mpsc::Receiver;
use std::vec;
use hex::{encode, decode};
use std::sync::{Mutex, mpsc};

use crate::database::db::{DB, DbRequest, DbPayload, DbResponse};
use crate::database::tables::{TableStruct, TableEnum};

pub mod tables;
mod db;

pub fn start() -> Result<(), DbError> {
    db::start()
}

pub fn append(row: Row, table: TableEnum) -> Result<(), DbError> {
    let tx = DB.lock().unwrap().tx.clone().unwrap();
    tx.send(DbRequest { tx: None, table, payload: DbPayload::Append(row) }).unwrap();
    Ok(())
}

pub fn delete(fkey: u32, table: TableEnum) -> Result<(), DbError> {
    let tx = DB.lock().unwrap().tx.clone().unwrap();
    tx.send(DbRequest { tx: None, table, payload: DbPayload::Delete(fkey) }).unwrap();
    Ok(())
}

pub fn edit(fkey: u32, row: Row, table: TableEnum) -> Result<(), DbError> {
    let tx = DB.lock().unwrap().tx.clone().unwrap();
    tx.send(DbRequest { tx: None, table, payload: DbPayload::Edit((fkey, row)) }).unwrap();
    Ok(())
}

pub fn read(table: TableEnum) -> Result<DbResponse, DbError> {
    let sender = DB.lock().unwrap().tx.clone().unwrap();
    let (tx, rx) = mpsc::channel::<DbResponse>();
    sender.send(DbRequest { tx: Some(tx), table, payload: DbPayload::Read }).unwrap();
    Ok(rx.recv().unwrap())
}

pub fn queue_read(table: TableEnum) -> Result<Receiver<DbResponse>, DbError> {
    let sender = DB.lock().unwrap().tx.clone().unwrap();
    let (tx, rx) = mpsc::channel::<DbResponse>();
    sender.send(DbRequest { tx: Some(tx), table, payload: DbPayload::Read }).unwrap();
    Ok(rx)
}

pub enum Column {
    FKey(u32),
    UInt(u32),
    Int(i32),
    CharVec(String),
    Double(f64),
    VecU8(Vec<u8>),
}

impl Column {
    pub fn into(&self) -> String {
        match self {
            Column::FKey(x) => x.to_string(),
            Column::UInt(x) => x.to_string(),
            Column::Int(x) => x.to_string(),
            Column::CharVec(x) => x.to_string(),
            Column::Double(x) => x.to_string(),
            Column::VecU8(x) => encode(x),
        }
    }
}

enum ColumnType {
    FKey(String),
    UInt,
    Int,
    CharVec,
    Double,
    VecU8,
}


impl ColumnType {

    fn map_string(&self, input: &str) -> Result<Column, DbError> {
        match self {
            ColumnType::FKey(_) => return Ok(Column::FKey(parse_as(input)?)),
            ColumnType::UInt => return Ok(Column::UInt(parse_as(input)?)),
            ColumnType::Int => return Ok(Column::Int(parse_as(input)?)),
            ColumnType::Double => return Ok(Column::Double(parse_as(input)?)),
            ColumnType::CharVec => return Ok(Column::CharVec(String::from(input))),
            ColumnType::VecU8 => return Ok(Column::VecU8(parse_hex(input)?)),
        };
    }

}

fn parse_as<T: FromStr>(input: &str) -> Result<T, DbError> {
    match input.parse::<T>() {
        Ok(thing) => Ok(thing),
        Err(_) => Err(DbError::Parse),
    }
}

fn parse_hex(input: &str) -> Result<Vec<u8>, DbError> {
    match decode(input) {
        Ok(data) => Ok(data),
        Err(_) => Err(DbError::HexDecodeError),
    }
}

pub struct Schema {
    cols: Vec<ColumnType>,
}

pub struct Row {
    datacols: Vec<Column>,
}

impl Row {
    pub fn new() -> Self {
        Row{datacols: vec![]}
    }

    pub fn to_row_string(&self, pk: u32) -> String {
        let mut out = String::new();
        out += pk.to_string().as_str();
        for col in &self.datacols {
            out.push(',');
            out += col.into().as_str();
        }
        out.push('\n');
        out
    }
}

#[derive(Clone)]
pub struct Table<T: TableStruct> {
    table: Option<HashMap<u32, T>>,
    to_append: Vec<u32>,
    to_delete: Vec<u32>,
    byte_offset_map: Option<HashMap<u32, u64>>,
}

impl<T: TableStruct> Table<T> {
    pub const fn new() -> Self {
        Self {
            table: None,
            to_append: Vec::new(),
            to_delete: Vec::new(),
            byte_offset_map: None,
        }
    }

    pub fn rows(&self) -> Vec<(&u32, &T)> {
        let mut out = vec![];
        for (key, row) in self.table.as_ref().unwrap() {
            out.push((key, row));
        }
        out
    }

    pub fn add(&mut self, new_row: T) -> u32 {
        let newpk = self.table.as_mut().unwrap().keys().copied().max().unwrap_or(0) + 1;
        self.table.as_mut().unwrap().insert(newpk, new_row);
        self.to_append.push(newpk);
        newpk
    }

    /// Remove from memory, mark for deletion
    pub fn remove(&mut self, pk: u32) {
        self.table.as_mut().unwrap().remove(&pk);
        self.to_delete.push(pk);
    }

    /// Removes row with the given pk, and returns the pk to the new, edited row.
    /// The original row is removed and marked for deletion. New row will be appended to eof.
    pub fn edit(&mut self, new_row: (u32, T)) -> u32 {
        self.remove(new_row.0);
        self.to_delete.push(new_row.0);
        let newpk = self.add(new_row.1);
        self.to_append.push(newpk);
        newpk
    }
}

impl<T: TableStruct> Default for Table<T> {
    fn default() -> Self {
        Self {
            table: None,
            to_append: vec![],
            to_delete: vec![],
            byte_offset_map: None,
        }
    }
}

#[derive(Debug)]
pub enum DbError {
    Read,
    Parse,
    Write,
    ColFormat,
    GeneralIO,
    FileNotFound,
    TableNotFound,
    RowNotFound,
    HexDecodeError,
    DbNotStarted,
}

impl From<std::io::Error> for DbError {
    fn from(_t: std::io::Error) -> Self {
        DbError::GeneralIO
    }
}