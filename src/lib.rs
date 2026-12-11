//! df — report file system disk space usage.
#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

/// One filesystem entry.
#[derive(Debug, Clone)]
pub struct FsEntry {
    pub fs: String,
    pub size: u64,
    pub used: u64,
    pub avail: u64,
    pub use_pct: u32,
    pub mount: String,
}

/// Parse /proc/mounts and statvfs each mount.
pub fn collect() -> Vec<FsEntry> {
    let mounts = match fs::read_to_string("/proc/mounts") {
        Ok(m) => m,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in mounts.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let dev = parts[0];
        let mount = parts[1];
        // skip pseudo filesystems
        if matches!(
            dev,
            "tmpfs"
                | "devtmpfs"
                | "proc"
                | "sysfs"
                | "cgroup"
                | "cgroup2"
                | "devpts"
                | "mqueue"
                | "shm"
                | "securityfs"
                | "debugfs"
                | "tracefs"
                | "configfs"
                | "fusectl"
                | "pstore"
                | "bpf"
                | "hugetlbfs"
                | "autofs"
                | "binfmt_misc"
                | "ramfs"
                | "overlay"
                | "nsfs"
                | "efivarfs"
        ) {
            continue;
        }
        if let Ok(st) = fs::metadata(mount) {
            let _ = st;
        }
        // use statvfs via /proc? std doesn't expose statvfs; approximate via metadata?
        // Rust std lacks statvfs — read /proc/mounts only gives mount info.
        // Use rustix? we have rustix dep.
        if let Ok(v) = statvfs(mount) {
            let total = v.f_blocks * v.f_frsize;
            let free = v.f_bfree * v.f_frsize;
            let avail = v.f_bavail * v.f_frsize;
            let used = total.saturating_sub(free);
            let pct = (used.saturating_mul(100) / total.max(1)) as u32;
            out.push(FsEntry {
                fs: dev.to_string(),
                size: total,
                used,
                avail,
                use_pct: pct,
                mount: mount.to_string(),
            });
        }
    }
    out
}

#[derive(Debug)]
struct Statvfs {
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_frsize: u64,
}

fn statvfs(path: &str) -> std::io::Result<Statvfs> {
    rustix::fs::statvfs(Path::new(path))
        .map(|v| Statvfs {
            f_blocks: v.f_blocks,
            f_bfree: v.f_bfree,
            f_bavail: v.f_bavail,
            f_frsize: v.f_frsize,
        })
        .map_err(|e| std::io::Error::other(e.to_string()))
}

/// Format bytes as human-readable.
pub fn human(n: u64) -> String {
    const U: [&str; 5] = ["", "K", "M", "G", "T"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n}")
    } else {
        format!("{v:.1}{}", U[i])
    }
}
