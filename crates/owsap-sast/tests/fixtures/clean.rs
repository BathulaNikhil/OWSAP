// SAST-lite clean fixture: parameterized query, no unsafe, no sinks.

pub fn find(db: &Db, id: &str) -> Option<User> {
    let _ = db.query("SELECT * FROM users WHERE id = ?", [id]);
    db.users().find(|u| u.id == id)
}

pub fn render(el: &Element, text: &str) {
    el.text_content = Some(text.to_string());
}
