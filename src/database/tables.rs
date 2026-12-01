use crate::database::{Row, Schema, DbError, Column, ColumnType::*, Table};

pub fn init_tables() -> Vec<(String, Schema)> {
    let user = Schema{cols: vec![CharVec,CharVec,UInt,VecU8]};
    vec![
        (String::from("user"), user),
    ]
}

pub enum TableEnum {
    User,
}

impl TableEnum {
    // this converts enums to file path names
    pub fn as_str(&self) -> String {
        match self {
            TableEnum::User => "user".to_string(),
        }
    }
}

pub enum DbResponseContent {
    User(Table<User>),
    Empty,
}

#[derive(Clone)]
pub struct User {
    pub username: String,
    pub pswdhash: String,
    pub score: u32,
    pub keys: Vec<u8>,
}

impl TableStruct for User {

    fn from_row(data: Row) -> Result<Self, DbError> {
        if data.datacols.len() != 4 {
            return Err(DbError::ColFormat);
        }

        let mut datacols = data.datacols.into_iter();
        let username = match datacols.next().unwrap() {
            Column::CharVec(un) => un,
            _ => return Err(DbError::ColFormat),
        };
        let pswdhash = match datacols.next().unwrap() {
            Column::CharVec(hash) => hash,
            _ => return Err(DbError::ColFormat),
        };
        let score = match datacols.next().unwrap() {
            Column::UInt(score) => score,
            _ => return Err(DbError::ColFormat),
        };
        let keys = match datacols.next().unwrap() {
            Column::VecU8(keys) => keys,
            _ => return Err(DbError::ColFormat),
        };
        Ok(User{username: username, pswdhash: pswdhash, score: score, keys: keys})
    }

    fn to(self) -> Row {
        Row{
            datacols: vec![
            Column::CharVec(self.username),
            Column::CharVec(self.pswdhash),
            Column::UInt(self.score),
            Column::VecU8(self.keys),
        ]
        }
    }

}

pub trait TableStruct: Sized + Clone {
    fn from_row(data: Row) -> Result<Self, DbError>;

    fn to(self) -> Row;
}
