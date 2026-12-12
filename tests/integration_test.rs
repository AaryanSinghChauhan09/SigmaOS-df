use pretty_assertions::assert_eq;
use sigmaos_df::{human_readable, read_mount_list};

// -h/--human-readable option bits (AUTOSCALE | SI | BASE_1024).
const HUMAN_H: i32 = 16 | 128 | 32;

#[test]
fn collects_filesystems() {
    let entries = read_mount_list();
    assert!(!entries.is_empty());
    assert!(entries.iter().any(|e| e.mountdir == "/"));
}

#[test]
fn human_format() {
    assert_eq!(human_readable(512, HUMAN_H, 1, 1), "512");
    assert_eq!(human_readable(2048, HUMAN_H, 1, 1), "2.0K");
}
