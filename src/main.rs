use cs_128h_project::database::{self, tables::{TableEnum, TableStruct}};


fn main() -> Result<(), database::DbError> {
    database::start()?;
    let newuser = database::tables::User{username: String::from("dills"), pswdhash: "blah".to_string(), score: 0, keys: b"blah".to_vec() };
    database::append(newuser.to(), TableEnum::User)?;

    Ok(())
}
