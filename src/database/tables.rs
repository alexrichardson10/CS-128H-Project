use crate::database::{Row, Schema, DbError, Column, ColumnType::*};

pub fn init_tables() -> Vec<(String, Schema)> {
    let user = Schema{cols: vec![CharVec,CharVec,UInt,VecU8]};
    vec![
        (String::from("user"), user),
    ]
}

pub struct User {
    pub username: String,
    pub pswdhash: String,
}

impl TableStruct for User {

    fn from(data: Row) -> Result<Self, DbError> {
        if data.datacols.len() != 2 {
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
        Ok(User{username: username, pswdhash: pswdhash})
    }

    fn to(self) -> Row {
        Row{
            datacols: vec![
            Column::CharVec(self.username),
            Column::CharVec(self.pswdhash),
        ]
        }
    }

}

pub trait TableStruct: Sized {
    fn from(data: Row) -> Result<Self, DbError>;

    fn to(self) -> Row;
}
