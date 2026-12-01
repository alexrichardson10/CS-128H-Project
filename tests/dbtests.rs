use cs_128h_project::database::{tables::User, *};

#[test]
fn add_one_hundred_rows_then_delete_all() {
    let tablename = String::from("user");
    let db = new_database(String::from("testdb")).unwrap();
    let mut usertable = db.read_table::<User>(&tablename).unwrap();
    for i in 0..100 as u8 {
        usertable.add(User { username: format!("user{}", &i), pswdhash: "randomcraphere".into() });
    }
    db.write_table(&tablename, usertable).unwrap();
    let usertable = db.read_table::<User>(&tablename).unwrap();
    assert!(usertable.rows().iter().count() >= 100);

}