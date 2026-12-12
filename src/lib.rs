//! df — report file system disk space usage.
//!
//! Faithful port of the reference implementation's observable behavior:
//! mountinfo parsing, dummy/remote filtering, per-device deduplication,
//! statvfs accounting, human-readable scaling (ceiling inexact style),
//! and the auto-width columnar table.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

// ---------- options ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderMode {
    Default,
    Inodes,
    Human,
    Posix,
    Output,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Source,
    Fstype,
    Itotal,
    Iused,
    Iavail,
    Ipcent,
    Size,
    Used,
    Avail,
    Pcent,
    File,
    Target,
}

impl Field {
    pub fn from_arg(s: &str) -> Option<Field> {
        Some(match s {
            "source" => Field::Source,
            "fstype" => Field::Fstype,
            "itotal" => Field::Itotal,
            "iused" => Field::Iused,
            "iavail" => Field::Iavail,
            "ipcent" => Field::Ipcent,
            "size" => Field::Size,
            "used" => Field::Used,
            "avail" => Field::Avail,
            "pcent" => Field::Pcent,
            "file" => Field::File,
            "target" => Field::Target,
            _ => return None,
        })
    }
    pub fn arg_name(self) -> &'static str {
        match self {
            Field::Source => "source",
            Field::Fstype => "fstype",
            Field::Itotal => "itotal",
            Field::Iused => "iused",
            Field::Iavail => "iavail",
            Field::Ipcent => "ipcent",
            Field::Size => "size",
            Field::Used => "used",
            Field::Avail => "avail",
            Field::Pcent => "pcent",
            Field::File => "file",
            Field::Target => "target",
        }
    }
    fn caption(self) -> &'static str {
        match self {
            Field::Source => "Filesystem",
            Field::Fstype => "Type",
            Field::Itotal => "Inodes",
            Field::Iused => "IUsed",
            Field::Iavail => "IFree",
            Field::Ipcent => "IUse%",
            Field::Size => "blocks",
            Field::Used => "Used",
            Field::Avail => "Available",
            Field::Pcent => "Use%",
            Field::File => "File",
            Field::Target => "Mounted on",
        }
    }
    fn min_width(self) -> usize {
        match self {
            Field::Source => 14,
            Field::Fstype => 4,
            Field::Size | Field::Used | Field::Avail => 5,
            Field::Pcent | Field::Ipcent => 4,
            Field::File | Field::Target => 0,
            _ => 5,
        }
    }
    fn align_right(self) -> bool {
        !matches!(
            self,
            Field::Source | Field::Fstype | Field::File | Field::Target
        )
    }
}

const ALL_ARGS: &str = "source,fstype,itotal,iused,iavail,ipcent,size,used,avail,pcent,file,target";

// human.h option bits (gnulib values; ceiling == 0).
const HUMAN_CEILING: i32 = 0;
const HUMAN_ROUND_NEAREST: i32 = 1;
const HUMAN_FLOOR: i32 = 2;
const HUMAN_SUPPRESS_POINT_ZERO: i32 = 8;
const HUMAN_AUTOSCALE: i32 = 16;
const HUMAN_BASE_1024: i32 = 32;
const HUMAN_SI: i32 = 128;
const HUMAN_B: i32 = 256;

const POWER_LETTER: &[u8] = b" KMGTPEZYRQ";
const EXPONENT_MAX: usize = POWER_LETTER.len() - 1;

#[derive(Debug, Clone)]
pub struct DfOptions {
    pub show_all: bool,
    pub show_local: bool,
    pub print_type: bool,
    pub print_total: bool,
    pub posix_format: bool,
    pub sync: bool,
    pub select: Vec<String>,
    pub exclude: Vec<String>,
    pub output_fields: Vec<Field>,
    pub header_mode: HeaderMode,
    pub human_opts: i32,
    pub output_block_size: u64,
    pub files: Vec<String>,
}

impl Default for DfOptions {
    fn default() -> Self {
        Self {
            show_all: false,
            show_local: false,
            print_type: false,
            print_total: false,
            posix_format: false,
            sync: false,
            select: Vec::new(),
            exclude: Vec::new(),
            output_fields: Vec::new(),
            header_mode: HeaderMode::Default,
            human_opts: -1,
            output_block_size: 0,
            files: Vec::new(),
        }
    }
}

// ---------- mount table ----------

#[derive(Debug, Clone)]
pub struct MountEntry {
    pub devname: String,
    pub mountdir: String,
    pub fstype: String,
    pub mntroot: String,
    pub dev: u64,
    pub remote: bool,
    pub dummy: bool,
}

fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 4 <= b.len() {
            let oct = &b[i + 1..i + 4];
            if oct.iter().all(|c| (b'0'..=b'7').contains(c)) {
                out.push(u8::from_str_radix(std::str::from_utf8(oct).unwrap(), 8).unwrap());
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_remote_fstype(t: &str) -> bool {
    matches!(
        t,
        "nfs"
            | "nfs4"
            | "cifs"
            | "smbfs"
            | "smb3"
            | "sshfs"
            | "9p"
            | "9p2000"
            | "ceph"
            | "glusterfs"
            | "lustre"
            | "afs"
            | "codaa"
            | "fuse.sshfs"
    )
}

fn is_dummy_fstype(t: &str) -> bool {
    matches!(
        t,
        "autofs"
            | "proc"
            | "subfs"
            | "debugfs"
            | "devpts"
            | "fusectl"
            | "fuse.portal"
            | "mqueue"
            | "rpc_pipefs"
            | "sysfs"
            | "devfs"
            | "kernfs"
            | "devtmpfs"
    )
}

fn parse_dev_t(majmin: &str) -> u64 {
    let Some((a, b)) = majmin.split_once(':') else {
        return 0;
    };
    let (Ok(a), Ok(b)) = (a.parse::<u64>(), b.parse::<u64>()) else {
        return 0;
    };
    // Linux gnu_dev_makedev encoding, sufficient as a unique grouping key.
    let minor = (b & 0xff) | ((b & !0xff) << 12);
    let major = (a & 0xfff) | ((a & !0xfff) << 32);
    (major << 20) | minor
}

/// Read /proc/self/mountinfo (falls back to /proc/mounts).
pub fn read_mount_list() -> Vec<MountEntry> {
    let text = fs::read_to_string("/proc/self/mountinfo")
        .or_else(|_| fs::read_to_string("/proc/mounts"))
        .unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.contains(&"-") {
            // mountinfo format
            let dash = fields.iter().position(|f| *f == "-").unwrap();
            if fields.len() < dash + 3 || dash < 5 {
                continue;
            }
            let mountdir = unescape_mount(fields[4]);
            let opts = fields[5..dash].join(",");
            let fstype = fields[dash + 1].to_string();
            let devname = unescape_mount(fields[dash + 2]);
            let bind = opts.split(',').any(|o| o == "bind");
            let dummy = is_dummy_fstype(&fstype) || (fstype == "none" && !bind);
            let remote = devname.contains(':') || is_remote_fstype(&fstype);
            out.push(MountEntry {
                devname,
                mountdir,
                fstype,
                mntroot: unescape_mount(fields[3]),
                dev: parse_dev_t(fields[2]),
                remote,
                dummy,
            });
        } else if fields.len() >= 2 {
            // /proc/mounts format: dev dir type opts dump pass
            let devname = unescape_mount(fields[0]);
            let mountdir = unescape_mount(fields[1]);
            let fstype = fields[2].to_string();
            let opts = fields.get(3).copied().unwrap_or("");
            let bind = opts.split(',').any(|o| o == "bind");
            let dummy = is_dummy_fstype(&fstype) || (fstype == "none" && !bind);
            let remote = devname.contains(':') || is_remote_fstype(&fstype);
            out.push(MountEntry {
                devname,
                mountdir,
                fstype,
                mntroot: String::new(),
                dev: 0,
                remote,
                dummy,
            });
        }
    }
    out
}

fn stat_dev(path: &str) -> Option<u64> {
    fs::metadata(path).ok().map(|m| m.dev())
}

/// Per-device dedup, mirroring the reference filter_mount_list.
fn filter_mount_list(list: &mut Vec<MountEntry>, print_total: bool) {
    let mut by_dev: HashMap<u64, Vec<usize>> = HashMap::new();
    let mut kept: Vec<MountEntry> = Vec::with_capacity(list.len());
    for me in list.drain(..) {
        let dev = stat_dev(&me.mountdir).unwrap_or(me.dev);
        let idxs = by_dev.entry(dev).or_default();
        let mut action = 0; // 0 = keep new, 1 = replace idx, 2 = discard me
        for &si in idxs.iter().rev() {
            let seen = &kept[si];
            let target_nearer_root = seen.mountdir.len() > me.mountdir.len();
            let source_below_root = !seen.mntroot.is_empty()
                && !me.mntroot.is_empty()
                && seen.mntroot.len() < me.mntroot.len();
            if !print_total && me.remote && seen.remote && me.devname != seen.devname {
                continue;
            }
            if (me.devname.contains('/') && !seen.devname.contains('/'))
                || (target_nearer_root && !source_below_root)
                || (seen.devname != me.devname && me.mountdir == seen.mountdir)
            {
                action = 1;
                kept[si] = me.clone();
                break;
            } else {
                action = 2;
                break;
            }
        }
        match action {
            0 => {
                idxs.push(kept.len());
                kept.push(me);
            }
            1 => {
                // replaced in place; index list unchanged
                let _ = idxs;
            }
            _ => {}
        }
        // fix: replacement must record which index was replaced
        // (handled below by re-doing with explicit index)
        if action == 1 {
            // `kept[si]` was overwritten inside the loop; nothing else needed.
        }
    }
    *list = kept;
}

// ---------- statvfs ----------

#[derive(Debug, Clone, Copy)]
pub struct FsUsage {
    pub blocksize: u64,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
}

fn statvfs(path: &str) -> std::io::Result<FsUsage> {
    let p =
        CString::new(path).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let v = rustix::fs::statvfs(&p).map_err(std::io::Error::other)?;
    Ok(FsUsage {
        blocksize: if v.f_frsize != 0 {
            v.f_frsize
        } else {
            v.f_bsize
        },
        blocks: v.f_blocks,
        bfree: v.f_bfree,
        bavail: v.f_bavail,
        files: v.f_files,
        ffree: v.f_ffree,
    })
}

// ---------- human_readable ----------

fn style_of(opts: i32) -> i32 {
    opts & (HUMAN_ROUND_NEAREST | HUMAN_FLOOR | HUMAN_CEILING)
}

/// Port of gnulib human_readable covering df's option space.
/// `n` counted in `from` units; output scaled to `to` units.
/// Returns "<num><suffix>" where suffix is the SI letter (+B/iB) if HUMAN_SI.
pub fn human_readable(n: u128, opts: i32, from: u128, to: u128) -> String {
    let style = style_of(opts);
    let base: u128 = if opts & HUMAN_BASE_1024 != 0 {
        1024
    } else {
        1000
    };
    let autoscale = opts & HUMAN_AUTOSCALE != 0;

    let mut amt: u128 = 0;
    let mut tenths: u32 = 0;
    let mut rounding: u32 = 0;
    let mut exact = false;

    if to <= from {
        if from % to == 0 {
            let mult = from / to;
            let a = n.saturating_mul(mult);
            if a / mult == n {
                amt = a;
                exact = true;
            }
        }
    } else if from != 0 && to % from == 0 {
        let divisor = to / from;
        let r10 = (n % divisor) * 10;
        let r2 = (r10 % divisor) * 2;
        amt = n / divisor;
        tenths = (r10 / divisor) as u32;
        rounding = if r2 < divisor {
            u32::from(0 < r2)
        } else {
            2 + u32::from(divisor < r2)
        };
        exact = true;
    }

    if !exact {
        // float fallback with ceiling adjustment
        let val = n as f64 * (from as f64 / to as f64);
        amt = if val < u128::MAX as f64 {
            val.ceil() as u128
        } else {
            u128::MAX
        };
        tenths = 0;
        rounding = 0;
    }

    let mut exponent: i64 = -1;

    if autoscale {
        exponent = 0;
        if base <= amt {
            loop {
                let r10 = (amt % base) * 10 + tenths as u128;
                let r2 = (r10 % base) * 2 + (rounding as u128) / 2;
                amt /= base;
                tenths = (r10 / base) as u32;
                rounding = if r2 < base {
                    u32::from(r2 + rounding as u128 != 0)
                } else {
                    2 + u32::from(base < r2 + rounding as u128)
                };
                exponent += 1;
                if !(base <= amt) || exponent as usize >= EXPONENT_MAX {
                    break;
                }
            }

            if amt < 10 {
                let bump = match style {
                    HUMAN_ROUND_NEAREST => 2 < rounding + (tenths & 1),
                    HUMAN_CEILING => rounding != 0,
                    _ => false,
                };
                if bump {
                    tenths += 1;
                    rounding = 0;
                    if tenths == 10 {
                        amt += 1;
                        tenths = 0;
                    }
                }
                if amt < 10 && (tenths != 0 || opts & HUMAN_SUPPRESS_POINT_ZERO == 0) {
                    let mut s = format!("{amt}.{tenths}");
                    s.push_str(&si_suffix(exponent, opts, base));
                    return s;
                }
            }
        }
    }

    // final bump for the integer path
    let bump = match style {
        HUMAN_ROUND_NEAREST => 5 < tenths as u128 + u128::from((rounding != 0) && (amt & 1) == 1),
        HUMAN_CEILING => tenths != 0 || rounding != 0,
        _ => false,
    };
    if bump {
        amt += 1;
        if autoscale && amt == base && (exponent as usize) < EXPONENT_MAX {
            exponent += 1;
            amt = 1;
        }
    }

    let mut s = amt.to_string();
    if opts & HUMAN_SI != 0 {
        s.push_str(&si_suffix(exponent, opts, base));
    }
    s
}

fn si_suffix(exponent: i64, opts: i32, base: u128) -> String {
    let exp = if exponent < 0 { 0 } else { exponent };
    let mut out = String::new();
    if exp != 0 || opts & HUMAN_B != 0 {
        if opts & 64 != 0 {
            out.push(' ');
        }
        if exp != 0 {
            let c = if base == 1000 && exp == 1 {
                b'k'
            } else if (exp as usize) < POWER_LETTER.len() {
                POWER_LETTER[exp as usize]
            } else {
                b'?'
            };
            out.push(c as char);
        }
        if opts & HUMAN_B != 0 {
            if base == 1024 && exp != 0 {
                out.push('i');
            }
            out.push('B');
        }
    }
    out
}

// ---------- table ----------

struct Column {
    field: Field,
    caption: String,
}

#[derive(Default)]
struct Table {
    columns: Vec<Column>,
    rows: Vec<Vec<String>>,
    widths: Vec<usize>,
}

impl Table {
    fn add_row(&mut self, cells: Vec<String>) {
        for (i, c) in cells.iter().enumerate() {
            if i < self.widths.len() {
                self.widths[i] = self.widths[i].max(c.chars().count());
            }
        }
        self.rows.push(cells);
    }
    fn render(&self) -> String {
        let mut out = String::new();
        for row in &self.rows {
            for (col, cell) in row.iter().enumerate() {
                if col != 0 {
                    out.push(' ');
                }
                let f = self.columns[col].field;
                let width = self.widths[col];
                let cw = cell.chars().count();
                let fill = width.saturating_sub(cw);
                if f.align_right() {
                    for _ in 0..fill {
                        out.push(' ');
                    }
                    out.push_str(cell);
                } else {
                    out.push_str(cell);
                    if col + 1 < self.columns.len() {
                        for _ in 0..fill {
                            out.push(' ');
                        }
                    }
                }
            }
            out.push('\n');
        }
        out
    }
}

// ---------- engine ----------

pub struct Engine {
    opts: DfOptions,
    table: Table,
    pub stderr: String,
    pub exit_status: i32,
    processed: bool,
    show_listed: bool,
    grand_blocks: u128,
    grand_bfree: u128,
    grand_bavail: u128,
    grand_files: u128,
    grand_ffree: u128,
}

const UNKNOWN: u128 = u64::MAX as u128;

fn known(n: u64) -> bool {
    n != u64::MAX
}

impl Engine {
    pub fn new(opts: DfOptions) -> Self {
        let columns = Self::columns_for(&opts);
        let widths = columns.iter().map(|c| c.field.min_width()).collect();
        Self {
            opts,
            table: Table {
                columns,
                rows: Vec::new(),
                widths,
            },
            stderr: String::new(),
            exit_status: 0,
            processed: false,
            show_listed: false,
            grand_blocks: 0,
            grand_bfree: 0,
            grand_bavail: 0,
            grand_files: 0,
            grand_ffree: 0,
        }
    }

    fn columns_for(opts: &DfOptions) -> Vec<Column> {
        let mut fields: Vec<Field> = Vec::new();
        match opts.header_mode {
            HeaderMode::Output => {
                if opts.output_fields.is_empty() {
                    for name in ALL_ARGS.split(',') {
                        fields.push(Field::from_arg(name).unwrap());
                    }
                } else {
                    fields.extend_from_slice(&opts.output_fields);
                }
            }
            _ => {
                fields.push(Field::Source);
                if opts.print_type {
                    fields.push(Field::Fstype);
                }
                match opts.header_mode {
                    HeaderMode::Inodes => {
                        fields.extend([Field::Itotal, Field::Iused, Field::Iavail, Field::Ipcent]);
                    }
                    HeaderMode::Posix => {
                        fields.extend([Field::Size, Field::Used, Field::Avail, Field::Pcent]);
                    }
                    _ => {
                        fields.extend([Field::Size, Field::Used, Field::Avail, Field::Pcent]);
                    }
                }
                fields.push(Field::Target);
            }
        }
        fields
            .into_iter()
            .map(|f| Column {
                field: f,
                caption: f.caption().to_string(),
            })
            .collect()
    }

    fn has_field(&self, f: Field) -> bool {
        self.table.columns.iter().any(|c| c.field == f)
    }

    fn selected(&self, fstype: &str) -> bool {
        self.opts.select.is_empty() || self.opts.select.iter().any(|s| s == fstype)
    }
    fn excluded(&self, fstype: &str) -> bool {
        self.opts.exclude.iter().any(|s| s == fstype)
    }

    /// Emit the header row (called before data rows).
    pub fn header(&mut self) {
        let mut cells = Vec::with_capacity(self.table.columns.len());
        for col in &self.table.columns {
            let mut cell = match (self.opts.header_mode, col.field) {
                (HeaderMode::Output, Field::Size) => "Size".to_string(),
                (HeaderMode::Output, Field::Avail) => "Avail".to_string(),
                _ => col.caption.clone(),
            };
            if col.field == Field::Size
                && (self.opts.header_mode == HeaderMode::Default
                    || (self.opts.header_mode == HeaderMode::Output
                        && self.opts.human_opts & HUMAN_AUTOSCALE == 0))
            {
                // "<human>(block_size)-blocks"
                let hopts = HUMAN_SUPPRESS_POINT_ZERO
                    | HUMAN_AUTOSCALE
                    | HUMAN_SI
                    | (self.opts.human_opts & (HUMAN_BASE_1024 | HUMAN_B));
                // choose base by divisibility of output_block_size
                let mut hopts = hopts;
                let (mut q1000, mut q1024) =
                    (self.opts.output_block_size, self.opts.output_block_size);
                let (mut d1000, mut d1024);
                loop {
                    d1000 = q1000 % 1000 == 0;
                    q1000 /= 1000;
                    d1024 = q1024 % 1024 == 0;
                    q1024 /= 1024;
                    if !(d1000 && d1024) {
                        break;
                    }
                }
                // portable bool compare: false < true
                let dn1000 = u8::from(d1000);
                let dn1024 = u8::from(d1024);
                if dn1000 < dn1024 {
                    hopts |= HUMAN_BASE_1024;
                }
                if dn1024 < dn1000 {
                    hopts &= !HUMAN_BASE_1024;
                }
                if hopts & HUMAN_BASE_1024 == 0 {
                    hopts |= HUMAN_B;
                }
                let num = human_readable(self.opts.output_block_size as u128, hopts, 1, 1);
                cell = format!("{num}-blocks");
            } else if self.opts.header_mode == HeaderMode::Posix && col.field == Field::Size {
                cell = format!("{}-blocks", self.opts.output_block_size);
            } else if self.opts.header_mode == HeaderMode::Posix && col.field == Field::Pcent {
                cell = "Capacity".to_string();
            } else if self.opts.header_mode == HeaderMode::Human && col.field == Field::Size {
                cell = "Size".to_string();
            } else if self.opts.header_mode == HeaderMode::Human && col.field == Field::Avail {
                cell = "Avail".to_string();
            }
            cells.push(cell);
        }
        self.table.add_row(cells);
    }

    #[allow(clippy::too_many_arguments)]
    fn get_dev(
        &mut self,
        device: Option<&str>,
        mount_point: &str,
        file: Option<&str>,
        stat_file: Option<&str>,
        fstype: Option<&str>,
        me_dummy: bool,
        me_remote: bool,
        force_fsu: Option<FsUsage>,
        process_all: bool,
    ) {
        if me_remote && self.opts.show_local {
            return;
        }
        if me_dummy && !self.opts.show_all && !self.show_listed {
            return;
        }
        if let Some(t) = fstype {
            if !self.selected(t) || self.excluded(t) {
                return;
            }
        }
        if force_fsu.is_none() && !Path::new(mount_point).is_absolute() {
            return;
        }

        let stat_path = stat_file.unwrap_or(mount_point);
        let (fsu, placeholder) = match force_fsu {
            Some(f) => (Some(f), false),
            None => match statvfs(stat_path) {
                Ok(f) => (Some(f), false),
                Err(e) => {
                    let retryable = matches!(e.raw_os_error(), Some(2) | Some(13));
                    if process_all && retryable {
                        if !self.opts.show_all {
                            return;
                        }
                        (None, true)
                    } else {
                        self.stderr
                            .push_str(&format!("df: {}: {}\n", stat_path, errstr(&e)));
                        self.exit_status = 1;
                        return;
                    }
                }
            },
        };

        let mut fsu = fsu.unwrap_or(FsUsage {
            blocksize: 1,
            blocks: u64::MAX,
            bfree: u64::MAX,
            bavail: u64::MAX,
            files: u64::MAX,
            ffree: u64::MAX,
        });

        // Over-mounted device check (show_all mode only): if the device
        // that actually owns stat_path differs from this mount's devname,
        // emit placeholder values.
        let mut overmounted = false;
        if process_all && self.opts.show_all && !placeholder {
            if let Ok(md) = fs::metadata(stat_path) {
                let sd = md.dev();
                if let Some(owner) = self.dev_owner(sd) {
                    let cur_remote = me_remote;
                    let own_remote = owner.remote;
                    if owner.devname != device.unwrap_or("") && !(own_remote && cur_remote) {
                        overmounted = true;
                    }
                }
            }
        }

        if fsu.blocks == 0 && !self.opts.show_all && !self.show_listed {
            return;
        }
        if force_fsu.is_none() {
            self.processed = true;
        }
        if overmounted {
            fsu = FsUsage {
                blocksize: 1,
                blocks: u64::MAX,
                bfree: u64::MAX,
                bavail: u64::MAX,
                files: u64::MAX,
                ffree: u64::MAX,
            };
            // fstype forced to "-" below via flag
        }

        if self.opts.print_total && force_fsu.is_none() {
            let iu = fsu.blocksize as u128;
            if known(fsu.blocks) {
                self.grand_blocks += iu * fsu.blocks as u128;
            }
            if known(fsu.bfree) {
                self.grand_bfree += iu * fsu.bfree as u128;
            }
            if known(fsu.bavail) {
                self.grand_bavail += iu * fsu.bavail as u128;
            }
            if known(fsu.files) {
                self.grand_files += fsu.files as u128;
            }
            if known(fsu.ffree) {
                self.grand_ffree += fsu.ffree as u128;
            }
        }

        let inp = fsu.blocksize as u128;
        let outp = self.opts.output_block_size as u128;
        let total = fsu.blocks as u128;
        let used = if known(fsu.blocks) && known(fsu.bfree) {
            Some(total.saturating_sub(fsu.bfree as u128))
        } else {
            None
        };
        let avail = fsu.bavail as u128;
        let itotal = fsu.files as u128;
        let iavail = fsu.ffree as u128;
        let iused = if known(fsu.files) && known(fsu.ffree) {
            Some(itotal.saturating_sub(iavail))
        } else {
            None
        };

        let dev_name = device.unwrap_or("-");
        let fstype_disp = if placeholder || overmounted {
            "-"
        } else {
            fstype.unwrap_or("-")
        };
        let file_disp = file.unwrap_or("-");

        let mut cells = Vec::with_capacity(self.table.columns.len());
        for col in &self.table.columns {
            let cell = match col.field {
                Field::Source => dev_name.to_string(),
                Field::Fstype => fstype_disp.to_string(),
                Field::Size => {
                    if total == UNKNOWN {
                        "-".to_string()
                    } else {
                        self.readable(total, inp, outp)
                    }
                }
                Field::Used => match used {
                    Some(u) => self.readable(u, inp, outp),
                    None => "-".to_string(),
                },
                Field::Avail => {
                    if avail == UNKNOWN {
                        "-".to_string()
                    } else {
                        self.readable(avail, inp, outp)
                    }
                }
                Field::Pcent => Self::pct_cell(used, Some(avail)),
                Field::Itotal => {
                    if itotal == UNKNOWN {
                        "-".to_string()
                    } else {
                        self.readable(itotal, 1, 1)
                    }
                }
                Field::Iused => match iused {
                    Some(u) => self.readable(u, 1, 1),
                    None => "-".to_string(),
                },
                Field::Iavail => {
                    if iavail == UNKNOWN {
                        "-".to_string()
                    } else {
                        self.readable(iavail, 1, 1)
                    }
                }
                Field::Ipcent => Self::pct_cell(iused, Some(iavail)),
                Field::File => file_disp.to_string(),
                Field::Target => mount_point.to_string(),
            };
            cells.push(cell);
        }
        self.table.add_row(cells);
    }

    fn readable(&self, n: u128, inp: u128, outp: u128) -> String {
        human_readable(n, self.opts.human_opts, inp, outp)
    }

    fn pct_cell(used: Option<u128>, avail: Option<u128>) -> String {
        let pct = match (used, avail) {
            (Some(u), Some(a)) if u != UNKNOWN && a != UNKNOWN => {
                let t = u + a;
                if t != 0 {
                    Some((u * 100).div_ceil(t))
                } else {
                    None
                }
            }
            _ => None,
        };
        match pct {
            Some(p) => format!("{p}%"),
            None => "-".to_string(),
        }
    }

    /// All mounted filesystems (no operands).
    pub fn all_entries(&mut self) {
        let mut mounts = read_mount_list();
        if !self.opts.show_all {
            filter_mount_list(&mut mounts, self.opts.print_total);
        }
        for me in &mounts {
            let (d, m, t) = (me.devname.clone(), me.mountdir.clone(), me.fstype.clone());
            self.get_dev(
                Some(&d),
                &m,
                None,
                None,
                Some(&t),
                me.dummy,
                me.remote,
                None,
                true,
            );
        }
    }

    /// Operand entries.
    pub fn entries_for(&mut self, files: &[String]) {
        self.show_listed = true;
        for name in files {
            let md = match fs::metadata(name) {
                Ok(m) => m,
                Err(e) => {
                    self.stderr
                        .push_str(&format!("df: {}: {}\n", name, errstr(&e)));
                    self.exit_status = 1;
                    continue;
                }
            };
            self.get_entry(name, md.dev(), md.mode() & 0o170000);
        }
    }

    fn mounts(&self) -> Vec<MountEntry> {
        read_mount_list()
    }

    /// Mount entry owning device DEV: the last matching entry in table
    /// order (mirrors the reference devlist "seen_last" behavior).
    fn dev_owner(&self, dev: u64) -> Option<MountEntry> {
        let mounts = self.mounts();
        mounts
            .iter()
            .rev()
            .find(|me| stat_dev(&me.mountdir) == Some(dev) || (me.dev != 0 && me.dev == dev))
            .cloned()
    }

    fn get_entry(&mut self, name: &str, st_dev: u64, mode: u32) {
        if mode & 0o170000 == 0o060000 || mode & 0o170000 == 0o020000 {
            // block/char device
            if self.get_device(name) {
                return;
            }
        }
        self.get_point(name, st_dev);
    }

    fn canon(p: &str) -> String {
        fs::canonicalize(p)
            .map(|c| c.to_string_lossy().into_owned())
            .unwrap_or_else(|_| p.to_string())
    }

    fn get_device(&mut self, device: &str) -> bool {
        let resolved = Self::canon(device);
        let dev = if Path::new(&resolved).is_absolute() {
            resolved.as_str()
        } else {
            device
        };
        let mounts = self.mounts();
        let mut best: Option<&MountEntry> = None;
        let mut best_len = usize::MAX;
        let mut best_accessible = false;
        for me in &mounts {
            let canon_dev = Self::canon(&me.devname);
            let devname = if Path::new(&canon_dev).is_absolute() {
                canon_dev.as_str()
            } else {
                me.devname.as_str()
            };
            if dev != devname {
                continue;
            }
            let accessible = fs::metadata(&me.mountdir).is_ok();
            let len = me.mountdir.len();
            if !(accessible || !best_accessible) && best_accessible {
                // an accessible best already exists; only accessible+shorter wins
            }
            let outer_ok = !best_accessible || len < best_len;
            if !outer_ok {
                continue;
            }
            if accessible {
                best_accessible = true;
            }
            if (accessible || (!best_accessible && len < best_len) || len < best_len)
                && (best.is_none() || len < best_len || (accessible && !best_accessible))
            {
                best = Some(me);
                best_len = len;
                if len == 1 {
                    break;
                }
            }
        }
        if let Some(me) = best {
            let (d, m, t) = (me.devname.clone(), me.mountdir.clone(), me.fstype.clone());
            self.get_dev(
                Some(&d),
                &m,
                Some(device),
                None,
                Some(&t),
                me.dummy,
                me.remote,
                None,
                false,
            );
            return true;
        }
        false
    }

    fn get_point(&mut self, point: &str, st_dev: u64) {
        let resolved = Self::canon(point);
        let mounts = self.mounts();
        let mut best_idx: Option<usize> = None;
        let mut best_len = 0usize;
        if resolved.starts_with('/') {
            let rlen = resolved.len();
            for (i, me) in mounts.iter().enumerate() {
                if me.fstype == "lofs" {
                    continue;
                }
                let best_is_dummy = best_idx.map_or(true, |bi| mounts[bi].dummy);
                if !(best_is_dummy || !me.dummy) {
                    continue;
                }
                let len = me.mountdir.len();
                if best_len <= len
                    && len <= rlen
                    && (len == 1
                        || ((len == rlen || resolved.as_bytes()[len] == b'/')
                            && resolved.as_bytes()[..len] == *me.mountdir.as_bytes()))
                {
                    best_idx = Some(i);
                    best_len = len;
                }
            }
            if let Some(i) = best_idx {
                let me = &mounts[i];
                if stat_dev(&me.mountdir) == Some(st_dev) {
                    let (d, m, t) = (me.devname.clone(), me.mountdir.clone(), me.fstype.clone());
                    let (dd, rr) = (me.dummy, me.remote);
                    self.get_dev(
                        Some(&d),
                        &m,
                        Some(point),
                        Some(point),
                        Some(&t),
                        dd,
                        rr,
                        None,
                        false,
                    );
                    return;
                }
            }
            // fallback: match by st_dev (last matching entry wins)
            let mut fb_idx: Option<usize> = None;
            for (i, me) in mounts.iter().enumerate() {
                if me.fstype == "lofs" {
                    continue;
                }
                let fb_is_dummy = fb_idx.map_or(true, |bi| mounts[bi].dummy);
                if !(fb_is_dummy || !me.dummy) {
                    continue;
                }
                if stat_dev(&me.mountdir) == Some(st_dev) {
                    fb_idx = Some(i);
                }
            }
            if let Some(i) = fb_idx {
                let me = &mounts[i];
                let (d, m, t) = (me.devname.clone(), me.mountdir.clone(), me.fstype.clone());
                let (dd, rr) = (me.dummy, me.remote);
                self.get_dev(
                    Some(&d),
                    &m,
                    Some(point),
                    Some(point),
                    Some(&t),
                    dd,
                    rr,
                    None,
                    false,
                );
                return;
            }
        }
        if let Some(mp) = find_mount_point(point, st_dev) {
            self.get_dev(
                None,
                &mp,
                Some(point),
                None,
                None,
                false,
                false,
                None,
                false,
            );
        }
    }

    /// Grand total row.
    pub fn grand_total(&mut self) {
        if !self.processed {
            return;
        }
        let fsu = FsUsage {
            blocksize: 1,
            blocks: self.grand_blocks as u64,
            bfree: self.grand_bfree as u64,
            bavail: self.grand_bavail as u64,
            files: self.grand_files as u64,
            ffree: self.grand_ffree as u64,
        };
        let mp = if self.has_field(Field::Source) {
            "-"
        } else {
            "total"
        };
        self.get_dev(
            Some("total"),
            mp,
            None,
            None,
            None,
            false,
            false,
            Some(fsu),
            false,
        );
    }

    pub fn render(&self) -> String {
        self.table.render()
    }
}

fn find_mount_point(point: &str, st_dev: u64) -> Option<String> {
    let md = fs::metadata(point).ok()?;
    if md.dev() != st_dev {
        return None;
    }
    let mut cur = Path::new(point).to_path_buf();
    loop {
        let parent = match cur.parent() {
            Some(p) if p != cur => p.to_path_buf(),
            _ => return Some(cur.to_string_lossy().into_owned()),
        };
        match fs::metadata(&parent) {
            Ok(pm) if pm.dev() != st_dev => return Some(cur.to_string_lossy().into_owned()),
            Ok(_) => cur = parent,
            Err(_) => return Some(cur.to_string_lossy().into_owned()),
        }
    }
}

fn errstr(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error ") {
        Some(i) if s.ends_with(')') => s[..i].to_string(),
        _ => s,
    }
}

/// Full df run: options already parsed; returns (stdout, stderr, code).
pub fn run(opts: &DfOptions) -> (String, String, i32) {
    let mut eng = Engine::new(opts.clone());
    eng.header();
    if opts.files.is_empty() {
        eng.all_entries();
    } else {
        eng.entries_for(&opts.files);
    }
    let processed = eng.processed;
    let mut out = String::new();
    let mut code = eng.exit_status;
    if processed {
        if opts.print_total {
            eng.grand_total();
        }
        out = eng.render();
    }
    let mut err = eng.stderr;
    if !processed && code == 0 {
        err.push_str("df: no file systems processed\n");
        code = 1;
    }
    (out, err, code)
}
