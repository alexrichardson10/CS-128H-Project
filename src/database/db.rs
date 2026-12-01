use super::*;
use super::tables::*;
use std::thread;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};

pub static DB: Mutex<Database> = Mutex::new(Database::new());
pub static DB_RUNNING: Mutex<bool> = Mutex::new(false);

pub fn start() -> Result<(), DbError> {
    let mut status = DB_RUNNING.lock().unwrap();
    if *status {return Ok(());}
    let mut db = DB.lock().unwrap();
    let (tx, rx) = mpsc::channel();
    db.tx = Some(tx);
    db.tables = tables::init_tables();
    db.folder = String::from("maindb");

    // this is where tables get read initially
    db.users = db.read_table(TableEnum::User)?;

    thread::spawn(move || {
        loop {
            let msg = rx.try_recv();

            match msg {
                Ok(request) => match process_request(request) {
                    Ok(_) => (),
                    Err(error) => println!("Db thread had an error: {:?}", error),
                },
                Err(TryRecvError::Empty) => todo!(),
                Err(TryRecvError::Disconnected) => todo!(),
            };
        }
    });
    *status = true;

    Ok(())
}

fn process_request(request: DbRequest) -> Result<(), DbError> {
    let mut db = DB.lock().unwrap();
    match request.table {
        TableEnum::User => process_payload(&db, &mut db.users, request),
    };
    Ok(())
}

fn process_payload<T: TableStruct>(db: &Database, table: &mut Table<T>, request: DbRequest) -> Result<(), DbError> {
    match request.payload {
        DbPayload::Append(row) => {table.add(T::from_row(row)?);}
        DbPayload::Delete(fkey) => {table.remove(fkey);}
        DbPayload::Edit((fkey, row)) => {table.edit((fkey, T::from_row(row)?));}
        DbPayload::Read => {request.tx.unwrap().send(DbResponse { content: db.clone_table_to_response(request.table ) }).unwrap();}
    };
    Ok(())
}

pub struct Database {
    pub folder: String,
    pub tx: Option<Sender<DbRequest>>,
    tables: Vec<(String, Schema)>,
    users: Table<User>,
}

pub struct DbRequest{
    pub tx: Option<Sender<DbResponse>>,
    pub table: TableEnum,
    pub payload: DbPayload,
}

pub struct DbResponse {
    pub content: DbResponseContent
}

pub enum DbPayload {
    Append(Row),
    Delete(u32),
    Edit((u32, Row)),
    Read,
}

impl Database {
    pub const fn new() -> Self {
        Self {
            folder: String::new(),
            tx: None,
            tables: vec![],
            users: Table::new(),
        }
    }

    fn get_table(&self, input: &String) -> Result<&Schema, DbError> {
        match self.tables.iter().find(|x| x.0 == *input) {
            Some(found) => Ok(&found.1),
            None => Err(DbError::TableNotFound),
        }
    }

    fn read_table<T: TableStruct>(&self, table: TableEnum) -> Result<Table<T>, DbError> {
        let table_pathname = self.table_path(&table.as_str());
        let file = match File::open(table_pathname) {
            Ok(f) => f,
            Err(_) => return Err(DbError::FileNotFound),
        };
        let mut reader = BufReader::new(file);
        
        let schema = self.get_table(&table.as_str())?;
        let mut table: HashMap<u32, T> = HashMap::new();
        let mut offset_map: HashMap<u32, u64> = HashMap::new();
        let mut totaloffset: u64 = 0;
        let mut line = String::new();
        while reader.read_line(&mut line)? != 0 {
            // check if row is deleted
            if !line.starts_with('D') {
                let cols: Vec<&str> = line.trim_end().split(',').collect();
                if cols.len() != (schema.cols.len() + 1) { return Err(DbError::ColFormat)};
    
                let pk: u32 = parse_as(cols[0])?;
                let mut row = Row::new();
                for (coltype, col) in cols[1..].iter().enumerate() {
                    row.datacols.push(schema.cols[coltype].map_string(col)?);
                }
                table.insert(pk, T::from_row(row)?);
                offset_map.insert(pk, totaloffset);
            }
            totaloffset += line.len() as u64;
            line.clear();
        }
        Ok(Table{table: Some(table), to_delete: vec![], to_append: vec![], byte_offset_map: Some(offset_map)})
    }

    fn write_table<T: TableStruct>(&self, tablename: &String, mut table: Table<T>) -> Result<(), DbError> {
        let _schema = self.get_table(tablename)?;

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.table_path(tablename))?;

        //deletion loop
        for delete_key in table.to_delete {
            let offset = match table.byte_offset_map.as_ref().unwrap().get(&delete_key) {
                Some(offset) => *offset,
                None => continue, // skip a key if it does not exist in byte offset map
            };
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(b"D")?;
        }

        //addition loop
        for append_key in table.to_append {
            let tablestruct = table.table.as_mut().unwrap().remove(&append_key).unwrap(); // take ownership with remove
            let rowstr = tablestruct.to().to_row_string(append_key);
            file.seek(SeekFrom::End(0))?;
            file.write_all(rowstr.as_bytes())?;
        }

        Ok(())
    }

    fn table_path(&self, tablename: &String) -> String {
        format!("{}/{}", path_for_database(&self.folder), tablename)
    }

    fn clone_table_to_response(&self, table: TableEnum) -> DbResponseContent {
        match table {
            TableEnum::User => DbResponseContent::User(self.users.clone()),
        }
    }
}

fn path_for_database(name: &String) -> String {
    let path: String = format!("data/{}", name);
    path
}
