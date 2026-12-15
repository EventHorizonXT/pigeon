mod db;

use db::{Db, PartialMessage};
use std::sync::Mutex;
use tauri::Manager;

type Conn<'a> = std::sync::MutexGuard<'a, rusqlite::Connection>;

fn with_conn<T>(db: &Db, f: impl FnOnce(&rusqlite::Connection) -> Result<T, String>) -> Result<T, String> {
    let conn: Conn = db.0.lock().map_err(|_| "数据库被占用".to_string())?;
    f(&conn)
}

#[tauri::command]
fn identity_get(db: tauri::State<Db>) -> Result<Option<db::Identity>, String> {
    with_conn(&db, |c| db::identity_get(c))
}

#[tauri::command]
fn identity_save(db: tauri::State<Db>, identity: db::Identity) -> Result<db::Identity, String> {
    with_conn(&db, |c| db::identity_save(c, &identity))
}

#[tauri::command]
fn contacts_list(db: tauri::State<Db>) -> Result<Vec<db::Contact>, String> {
    with_conn(&db, |c| db::contacts_list(c))
}

#[tauri::command]
fn contact_add(db: tauri::State<Db>, contact: db::Contact) -> Result<db::Contact, String> {
    with_conn(&db, |c| db::contact_add(c, &contact))
}

#[tauri::command]
fn contact_update(db: tauri::State<Db>, contact: db::Contact) -> Result<db::Contact, String> {
    with_conn(&db, |c| db::contact_update(c, &contact))
}

#[tauri::command]
fn contact_delete(db: tauri::State<Db>, id: i64) -> Result<(), String> {
    with_conn(&db, |c| db::contact_delete(c, id))
}

#[tauri::command]
fn messages_list(db: tauri::State<Db>, contact_id: Option<i64>) -> Result<Vec<db::Message>, String> {
    with_conn(&db, |c| db::messages_list(c, contact_id))
}

#[tauri::command]
fn message_add(db: tauri::State<Db>, message: db::Message) -> Result<db::Message, String> {
    with_conn(&db, |c| db::message_add(c, &message))
}

#[tauri::command]
fn message_set_status(db: tauri::State<Db>, id: i64, status: String) -> Result<(), String> {
    with_conn(&db, |c| db::message_set_status(c, id, &status))
}

#[tauri::command]
fn groups_list(db: tauri::State<Db>) -> Result<Vec<db::Group>, String> {
    with_conn(&db, |c| db::groups_list(c))
}

#[tauri::command]
fn group_upsert(db: tauri::State<Db>, group: db::Group) -> Result<db::Group, String> {
    with_conn(&db, |c| db::group_upsert(c, &group))
}

#[tauri::command]
fn group_delete(db: tauri::State<Db>, id: String) -> Result<(), String> {
    with_conn(&db, |c| db::group_delete(c, &id))
}

#[tauri::command]
fn messages_list_by_group(db: tauri::State<Db>, group_id: String) -> Result<Vec<db::Message>, String> {
    with_conn(&db, |c| db::messages_list_by_group(c, &group_id))
}

#[tauri::command]
fn message_exists_by_msg_id(db: tauri::State<Db>, msg_id: String) -> Result<bool, String> {
    with_conn(&db, |c| db::message_exists_by_msg_id(c, &msg_id))
}

#[tauri::command]
fn partial_list(db: tauri::State<Db>) -> Result<Vec<PartialMessage>, String> {
    with_conn(&db, |c| db::partial_list(c))
}

#[tauri::command]
fn partial_upsert(db: tauri::State<Db>, partial: PartialMessage) -> Result<(), String> {
    with_conn(&db, |c| db::partial_upsert(c, &partial))
}

#[tauri::command]
fn partial_delete(db: tauri::State<Db>, msg_id: String) -> Result<(), String> {
    with_conn(&db, |c| db::partial_delete(c, &msg_id))
}

#[tauri::command]
fn settings_get(db: tauri::State<Db>, key: String) -> Result<Option<String>, String> {
    with_conn(&db, |c| db::settings_get(c, &key))
}

#[tauri::command]
fn settings_set(db: tauri::State<Db>, key: String, value: String) -> Result<(), String> {
    with_conn(&db, |c| db::settings_set(c, &key, &value))
}

#[tauri::command]
fn wipe_all(db: tauri::State<Db>) -> Result<(), String> {
    with_conn(&db, |c| db::wipe_all(c))
}

#[tauri::command]
fn write_text_file(path: String, contents: String) -> Result<(), String> {
    db::write_text_file(&path, &contents)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            let conn = db::open(&dir.join("pigeon.db"))?;
            app.manage(Db(Mutex::new(conn)));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            identity_get,
            identity_save,
            contacts_list,
            contact_add,
            contact_update,
            contact_delete,
            messages_list,
            messages_list_by_group,
            message_add,
            message_set_status,
            message_exists_by_msg_id,
            groups_list,
            group_upsert,
            group_delete,
            partial_list,
            partial_upsert,
            partial_delete,
            settings_get,
            settings_set,
            wipe_all,
            write_text_file,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
