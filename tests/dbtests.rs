use cs_128h_project::database::{tables::User, *};
use rand;

#[test]
fn add_one_hundred_rows_then_delete_all() {
    let tablename = String::from("user");
    let db = new_database(String::from("testdb")).unwrap();
    let mut usertable = db.read_table::<User>(&tablename).unwrap();
    for i in 0..100 as u8 {
        usertable.add(User { username: format!("user{}", &i), pswdhash: random_hash() });
    }
    db.write_table(&tablename, usertable).unwrap();
    let mut usertable = db.read_table::<User>(&tablename).unwrap();
    assert!(usertable.rows().iter().count() >= 100);
    let to_delete: Vec<u32> = usertable.rows().iter().map(|(x, _)| **x).collect();
    for i in to_delete.into_iter() {
        usertable.remove(i);
    }
    db.write_table(&tablename, usertable).unwrap();
    assert!(db.read_table::<User>(&tablename).unwrap().rows().iter().count() == 0);
    db.compact(&tablename);
}

fn random_hash() -> String {
    rand::random_iter::<char>().take(16).collect()
}

fn random_user() -> String {
    "user".to_string() + &rand::random_iter::<char>().take(12).collect::<String>()
}