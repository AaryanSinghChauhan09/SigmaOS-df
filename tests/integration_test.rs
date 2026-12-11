use pretty_assertions::assert_eq;
use sigmaos_df::{collect, human};

#[test]
fn collects_filesystems() {
    let entries = collect();
    assert!(!entries.is_empty());
    assert!(entries.iter().any(|e| e.mount == "/"));
}

#[test]
fn human_format() {
    assert_eq!(human(512), "512");
    assert_eq!(human(2048), "2.0K");
}
