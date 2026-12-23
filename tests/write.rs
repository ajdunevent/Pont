//! Changes reach the backend as Proton changes, the store follows, and the
//! client hears what IMAP promises.

mod common;

use common::{Client, Fake, entry};
use pont::api::{LABEL_TYPE_FOLDER, LABEL_TYPE_LABEL, Label};
use pont::imap::Change;
use pont::sync::SharedStore;
use std::sync::Arc;
use std::sync::atomic::Ordering;

fn ids(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

async fn setup() -> (SharedStore, Arc<Fake>, Client) {
    let store = common::new_store();
    {
        let s = store.lock().unwrap();
        s.upsert_label(&Label {
            id: "L1".into(),
            name: "Camping".into(),
            path: "Camping".into(),
            kind: LABEL_TYPE_LABEL,
            ..Default::default()
        })
        .unwrap();
        s.upsert_label(&Label {
            id: "F1".into(),
            name: "Work".into(),
            path: "Work".into(),
            kind: LABEL_TYPE_FOLDER,
            ..Default::default()
        })
        .unwrap();
        s.upsert_message(&entry("a", &["0", "5"], 1)).unwrap();
        s.upsert_message(&entry("b", &["0", "5"], 0)).unwrap();
        s.upsert_message(&entry("c", &["3", "5"], 0)).unwrap();
        s.upsert_message(&entry("d", &["3", "5", "10"], 0)).unwrap();
        s.upsert_message(&entry("e", &["F1", "5"], 0)).unwrap();
    }
    let fake = Arc::new(Fake::new());
    let addr = common::start(store.clone(), fake.clone()).await;
    let mut c = Client::connect(addr).await;
    assert!(
        c.command("l", "LOGIN u p")
            .await
            .last()
            .unwrap()
            .starts_with("l OK")
    );
    (store, fake, c)
}

#[tokio::test]
async fn flags() {
    let (store, fake, mut c) = setup().await;
    let select = c.command("s", "SELECT INBOX").await;
    assert!(
        select
            .iter()
            .any(|l| l
                .contains("PERMANENTFLAGS (\\Seen \\Flagged \\Answered \\Deleted $Forwarded \\*)")),
        "{select:?}"
    );
    assert!(select.last().unwrap().contains("[READ-WRITE]"));

    let reply = c
        .command("1", "UID STORE 1:2 +FLAGS (\\Seen \\Flagged $Junk)")
        .await;
    assert_eq!(
        reply,
        vec![
            "* 1 FETCH (UID 1 FLAGS (\\Seen \\Flagged $Junk))",
            "* 2 FETCH (UID 2 FLAGS (\\Seen \\Flagged $Junk))",
            "1 OK STORE done",
        ]
    );
    // b was read already, so only a is marked read.
    assert_eq!(
        fake.applied(),
        vec![
            Change::Read {
                ids: ids(&["a"]),
                read: true
            },
            Change::Label {
                ids: ids(&["a", "b"]),
                label_id: "10".into(),
                add: true
            },
        ]
    );
    {
        let s = store.lock().unwrap();
        assert_eq!(s.message("a").unwrap().unwrap().unread, 0);
        // Starring added both to Starred, where d already was.
        assert_eq!(s.uids("10").unwrap().len(), 3);
    }

    let reply = c
        .command("2", "STORE 1 -FLAGS.SILENT ($Junk \\Flagged)")
        .await;
    assert_eq!(reply, vec!["2 OK STORE done"]);
    let fetch = c.command("3", "FETCH 1 FLAGS").await;
    assert_eq!(fetch[0], "* 1 FETCH (FLAGS (\\Seen))");
}

#[tokio::test]
async fn expunge_removes_the_label_and_trash_deletes() {
    let (store, fake, mut c) = setup().await;
    c.command("s", "SELECT INBOX").await;
    c.command("1", "STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    let reply = c.command("2", "EXPUNGE").await;
    assert_eq!(reply, vec!["* 2 EXPUNGE", "2 OK EXPUNGE done"]);
    assert_eq!(
        fake.applied(),
        vec![Change::Label {
            ids: ids(&["b"]),
            label_id: "0".into(),
            add: false
        }]
    );
    // Still in All Mail.
    assert!(store.lock().unwrap().uid_of("5", "b").unwrap().is_some());

    // In Trash, c has no other place and goes for good; d is starred and stays.
    c.command("s2", "SELECT Trash").await;
    c.command("3", "STORE 1:2 +FLAGS.SILENT (\\Deleted)").await;
    let reply = c.command("4", "UID EXPUNGE 1:*").await;
    assert_eq!(
        reply,
        vec!["* 2 EXPUNGE", "* 1 EXPUNGE", "4 OK EXPUNGE done"]
    );
    let applied = fake.applied();
    assert_eq!(
        applied[1],
        Change::Label {
            ids: ids(&["c", "d"]),
            label_id: "3".into(),
            add: false
        }
    );
    assert_eq!(applied[2], Change::Delete { ids: ids(&["c"]) });
    let s = store.lock().unwrap();
    assert!(!s.has_message("c").unwrap());
    assert!(s.has_message("d").unwrap());
}

#[tokio::test]
async fn copy_and_move() {
    let (store, fake, mut c) = setup().await;
    c.command("s", "SELECT INBOX").await;
    let validity = store
        .lock()
        .unwrap()
        .mailbox_state("L1")
        .unwrap()
        .unwrap()
        .0;

    let reply = c.command("1", "UID COPY 1 Labels/Camping").await;
    assert_eq!(
        reply,
        vec![format!("1 OK [COPYUID {validity} 1 1] COPY done")]
    );

    let archive = store.lock().unwrap().mailbox_state("6").unwrap().unwrap().0;
    let reply = c.command("2", "UID MOVE 1:2 Archive").await;
    assert_eq!(
        reply,
        vec![
            format!("* OK [COPYUID {archive} 1,2 1,2] Moved"),
            "* 2 EXPUNGE".to_owned(),
            "* 1 EXPUNGE".to_owned(),
            "2 OK MOVE done".to_owned(),
        ]
    );
    assert_eq!(
        fake.applied()[1..],
        [
            Change::Label {
                ids: ids(&["a", "b"]),
                label_id: "6".into(),
                add: true
            },
            Change::Label {
                ids: ids(&["a", "b"]),
                label_id: "0".into(),
                add: false
            },
        ]
    );

    // From a folder into a label the message keeps its folder.
    c.command("s2", "SELECT Folders/Work").await;
    let reply = c.command("3", "MOVE 1 Labels/Camping").await;
    assert_eq!(reply.last().unwrap(), "3 OK MOVE done");
    assert!(!reply.iter().any(|l| l.contains("EXPUNGE")));
    assert!(store.lock().unwrap().uid_of("F1", "e").unwrap().is_some());

    let reply = c.command("4", "COPY 1 \"All Mail\"").await;
    assert!(reply[0].starts_with("4 NO"));
    c.command("s3", "SELECT INBOX").await;
    let reply = c.command("5", "MOVE 1 Nowhere").await;
    assert!(reply[0].starts_with("5 NO [TRYCREATE]"), "{reply:?}");
}

#[tokio::test]
async fn a_failure_answers_no_and_rereads_proton() {
    let (_store, fake, mut c) = setup().await;
    c.command("s", "SELECT INBOX").await;
    *fake.fail_from.lock().unwrap() = Some(0);
    let reply = c.command("1", "STORE 1 +FLAGS (\\Seen)").await;
    assert_eq!(reply, vec!["1 NO Changing flags failed: Proton refused it"]);
    assert_eq!(fake.refreshes.load(Ordering::SeqCst), 1);
    let fetch = c.command("2", "FETCH 1 FLAGS").await;
    assert_eq!(fetch[0], "* 1 FETCH (FLAGS ())");
}

#[tokio::test]
async fn read_only() {
    let (_store, fake, mut c) = setup().await;
    c.command("s", "EXAMINE INBOX").await;
    let reply = c.command("1", "STORE 1 +FLAGS (\\Seen)").await;
    assert!(reply[0].starts_with("1 NO"));
    assert!(fake.applied().is_empty());
}

#[tokio::test]
async fn append() {
    let (store, fake, mut c) = setup().await;
    let validity = store.lock().unwrap().mailbox_state("8").unwrap().unwrap().0;
    let reply = c
        .command("1", "APPEND Drafts (\\Seen \\Draft) {3+}\r\nabc")
        .await;
    assert_eq!(
        reply,
        vec![format!("1 OK [APPENDUID {validity} 1] APPEND done")]
    );
    assert_eq!(
        fake.appended.lock().unwrap()[0],
        ("8".to_owned(), b"abc".to_vec(), true)
    );
    assert!(
        store
            .lock()
            .unwrap()
            .uid_of("8", "appended1")
            .unwrap()
            .is_some()
    );
    let reply = c.command("2", "APPEND \"All Mail\" {3+}\r\nabc").await;
    assert!(reply[0].starts_with("2 NO"), "{reply:?}");
    let reply = c.command("3", "APPEND Nowhere {3+}\r\nabc").await;
    assert!(reply[0].starts_with("3 NO [TRYCREATE]"), "{reply:?}");
}

#[tokio::test]
async fn folders_and_labels() {
    let (store, fake, mut c) = setup().await;
    assert!(c.command("1", "CREATE Labels/Trips").await[0].starts_with("1 OK"));
    assert!(c.command("2", "CREATE Folders/Work/2026").await[0].starts_with("2 OK"));
    assert!(c.command("3", "CREATE Folders/Nope/2026").await[0].starts_with("3 NO"));
    assert!(c.command("4", "CREATE Elsewhere").await[0].starts_with("4 NO"));
    assert!(c.command("5", "CREATE Labels/A/B").await[0].starts_with("5 NO"));
    assert!(c.command("6", "RENAME Labels/Camping Labels/Hiking").await[0].starts_with("6 OK"));
    assert!(c.command("7", "RENAME Labels/Hiking Folders/Hiking").await[0].starts_with("7 NO"));
    assert!(c.command("8", "DELETE Archive").await[0].starts_with("8 NO"));
    assert!(c.command("9", "DELETE Labels/Trips").await[0].starts_with("9 OK"));
    assert_eq!(
        fake.applied(),
        vec![
            Change::CreateLabel {
                name: "Trips".into(),
                kind: LABEL_TYPE_LABEL,
                parent_id: None
            },
            Change::CreateLabel {
                name: "2026".into(),
                kind: LABEL_TYPE_FOLDER,
                parent_id: Some("F1".into())
            },
            Change::UpdateLabel {
                id: "L1".into(),
                name: "Hiking".into(),
                parent_id: None
            },
            Change::DeleteLabel { id: "new1".into() },
        ]
    );
    let list = c.command("10", "LIST \"\" \"Labels/*\"").await;
    assert_eq!(
        list,
        vec!["* LIST () \"/\" Labels/Hiking", "10 OK LIST done"]
    );
    assert!(
        store
            .lock()
            .unwrap()
            .mailbox_state("new2")
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn status_counts_messages_unseen_and_deleted() {
    let (_, _, mut c) = setup().await;
    // INBOX holds "a" (unread) and "b" (read).
    let lines = c
        .command("s", "STATUS INBOX (MESSAGES UNSEEN DELETED)")
        .await;
    assert!(
        lines[0].contains("MESSAGES 2")
            && lines[0].contains("UNSEEN 1")
            && lines[0].contains("DELETED 0"),
        "{lines:?}"
    );
    c.command("x", "SELECT INBOX").await;
    c.command("d", "STORE 2 +FLAGS (\\Deleted)").await;
    let lines = c.command("t", "STATUS INBOX (DELETED UNSEEN)").await;
    assert!(
        lines[0].contains("DELETED 1") && lines[0].contains("UNSEEN 1"),
        "{lines:?}"
    );
}

#[tokio::test]
async fn sessions_from_before_a_resync_are_ended() {
    let (store, _, mut c) = setup().await;
    c.command("s", "SELECT INBOX").await;
    {
        let mut s = store.lock().unwrap();
        let fresh = s.fresh_sibling().unwrap();
        s.replace_with(fresh).unwrap();
    }
    c.send("n NOOP").await;
    let line = c.line().await;
    assert!(
        line.starts_with("* BYE Pont resynced with Proton"),
        "{line}"
    );
}

/// Camel ignores LIST lines that answer LSUB, and then treats every
/// mailbox as unsubscribed; every mailbox counts as subscribed.
#[tokio::test]
async fn lsub_answers_with_lsub_lines() {
    let (_store, _fake, mut c) = setup().await;
    let list = c.command("l", "LIST \"\" \"*\"").await;
    let lsub = c.command("s", "LSUB \"\" \"*\"").await;
    assert_eq!(list.len(), lsub.len());
    for (l, s) in list.iter().zip(&lsub) {
        match l.strip_prefix("* LIST ") {
            Some(rest) => assert_eq!(*s, format!("* LSUB {rest}")),
            None => assert_eq!(*s, "s OK LSUB done"),
        }
    }
    assert!(lsub.contains(&"* LSUB (\\Noselect) \"/\" Labels".to_owned()));
}

/// Salutations recognises Pont by its greeting.
#[tokio::test]
async fn the_greeting_names_pont_and_its_version() {
    let addr = common::start(common::new_store(), Arc::new(Fake::new())).await;
    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut line = vec![0; 512];
    let n = tokio::io::AsyncReadExt::read(&mut socket, &mut line)
        .await
        .unwrap();
    let line = String::from_utf8_lossy(&line[..n]);
    let end = format!("] Pont {} ready", env!("CARGO_PKG_VERSION"));
    assert!(line.trim_end().ends_with(&end), "{line}");
}

/// Geary asks with LIST ... RETURN (SPECIAL-USE) when SPECIAL-USE is
/// advertised, which Pont cannot parse; plain LIST still marks the
/// special mailboxes.
#[tokio::test]
async fn special_use_is_marked_but_not_advertised() {
    let (_store, _fake, mut c) = setup().await;
    let caps = c.command("c", "CAPABILITY").await;
    assert!(!caps[0].contains("SPECIAL-USE"), "{caps:?}");
    let list = c.command("l", "LIST \"\" \"%\"").await;
    for line in [
        "* LIST (\\Sent) \"/\" Sent",
        "* LIST (\\Drafts) \"/\" Drafts",
        "* LIST (\\All) \"/\" \"All Mail\"",
    ] {
        assert!(list.contains(&line.to_owned()), "{list:?}");
    }
}

/// RFC 8970: PREVIEW is advertised and answered, with or without LAZY.
#[tokio::test]
async fn preview_is_advertised_and_answered() {
    let (_store, fake, mut c) = setup().await;
    *fake.build.lock().unwrap() = Some(|| {
        b"Subject: Hi\r\nContent-Type: text/html\r\n\r\n<p>Lunch at&nbsp;noon?</p>".to_vec()
    });
    let caps = c.command("c", "CAPABILITY").await;
    assert!(caps[0].contains(" PREVIEW"), "{caps:?}");
    c.command("s", "SELECT INBOX").await;
    // The fake keeps no copies, so a lazy preview is NIL.
    for (tag, items, want) in [
        ("p", "PREVIEW", "PREVIEW \"Lunch at noon?\""),
        ("q", "(UID PREVIEW (LAZY))", "PREVIEW NIL"),
    ] {
        let reply = c.command(tag, &format!("FETCH 1 {items}")).await;
        assert!(
            reply.last().unwrap().starts_with(&format!("{tag} OK")),
            "{reply:?}"
        );
        assert!(reply[0].starts_with("* 1 FETCH ("), "{reply:?}");
        assert!(reply[0].contains(want), "{reply:?}");
    }
}
