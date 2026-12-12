#![forbid(unsafe_code)]
use sigmaos_df::{run, DfOptions, Field, HeaderMode};
use std::env;
use std::process::ExitCode;

const USAGE: &str = "Usage: df [OPTION]... [FILE]...\n\nShow information about the file system disk space usage.\n\n  -B, --block-size=SIZE   scale sizes by SIZE before printing them\n  -h, --human-readable    print sizes in powers of 1024\n  -H, --si                print sizes in powers of 1000\n  -i, --inodes            list inode information instead of block usage\n  -k                    print sizes in 1K blocks\n  -l, --local            limit listing to local file systems\n  -m                    print sizes in 1M blocks\n  -P, --portability       use POSIX output format\n  -T, --print-type        print the file system type\n  -t, --type=TYPE         limit listing to file systems of TYPE\n  -x, --exclude-type=TYPE  limit listing to file systems not of TYPE\n      --total              produce a grand total\n      --output[=FIELD_LIST]  format output\n      --sync               sync data before getting usage (default)\n      --no-sync            do not sync data before getting usage\n      --help        display this help and exit\n      --version     output version information and exit";

fn usage_err(msg: &str) -> ! {
    eprintln!("df: {msg}");
    eprintln!("Try 'df --help' for more information.");
    std::process::exit(1);
}

fn fatal_arg(opt: &str, val: &str) -> ! {
    eprintln!("df: invalid {opt} argument '{val}'");
    std::process::exit(1);
}

/// gnulib humblock: parse a block-size spec.
/// Returns (opts_bits, block_size).
fn humblock(spec: Option<&str>) -> Result<(i32, u64), String> {
    const HUMAN_AUTOSCALE: i32 = 16;
    const HUMAN_BASE_1024: i32 = 32;
    const HUMAN_SI: i32 = 128;
    let spec = match spec {
        Some(s) => s.to_string(),
        None => {
            if let Ok(v) = env::var("BLOCK_SIZE") {
                v
            } else if let Ok(v) = env::var("BLOCKSIZE") {
                v
            } else {
                return Ok((
                    0,
                    if env::var_os("POSIXLY_CORRECT").is_some() {
                        512
                    } else {
                        1024
                    },
                ));
            }
        }
    };
    let mut spec = spec.as_str();
    let mut opts = 0i32;
    if let Some(rest) = spec.strip_prefix('\'') {
        opts |= 4; // human_group_digits
        spec = rest;
    }
    if spec == "human-readable" {
        return Ok((opts | HUMAN_AUTOSCALE | HUMAN_SI | HUMAN_BASE_1024, 1));
    }
    if spec == "si" {
        return Ok((opts | HUMAN_AUTOSCALE | HUMAN_SI, 1));
    }
    // xstrtoumax with suffix letters
    let bytes = spec.as_bytes();
    let mut i = 0;
    // optional sign? strtoumax accepts leading +/-, and 0x hex
    let mut val: u128 = 0;
    let mut base = 10u32;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        i += 1;
    }
    if i + 1 < bytes.len() && bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
        base = 16;
        i += 2;
        while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
            val = val * 16 + (bytes[i] as char).to_digit(16).unwrap() as u128;
            i += 1;
        }
    } else {
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            val = val * 10 + (bytes[i] - b'0') as u128;
            i += 1;
        }
    }
    if i == 0 || (base == 16 && i == 2) {
        return Err(spec.to_string());
    }
    // suffix
    let mut mult: u128 = 1;
    if i < bytes.len() {
        let c = bytes[i] as char;
        let p = match c {
            'b' => {
                i += 1;
                512
            }
            'B' => {
                i += 1;
                1024
            }
            'c' => {
                i += 1;
                1
            }
            'k' | 'K' | 'm' | 'M' | 'g' | 'G' | 't' | 'T' | 'p' | 'P' | 'e' | 'E' | 'z' | 'Z'
            | 'y' | 'Y' | 'w' | 'W' => {
                let lower = c.to_ascii_lowercase();
                let pow = match lower {
                    'k' => 1,
                    'm' => 2,
                    'g' => 3,
                    't' => 4,
                    'p' => 5,
                    'e' => 6,
                    'z' => 7,
                    'y' => 8,
                    'w' => 9,
                    _ => return Err(spec.to_string()),
                };
                i += 1;
                // optional iB or B
                let mut m = 1024u128.pow(pow);
                if i + 1 < bytes.len() && bytes[i] == b'i' && bytes[i + 1] == b'B' {
                    i += 2;
                } else if i < bytes.len() && bytes[i] == b'B' {
                    i += 1;
                    m = 1000u128.pow(pow);
                }
                m
            }
            _ => return Err(spec.to_string()),
        };
        mult = p;
        if i != bytes.len() {
            return Err(spec.to_string());
        }
    }
    let v = val.checked_mul(mult).ok_or_else(|| spec.to_string())?;
    if v == 0 || v > u64::MAX as u128 {
        return Err(spec.to_string());
    }
    Ok((opts, v as u64))
}

fn parse_args(args: &[String]) -> Result<DfOptions, i32> {
    let mut o = DfOptions::default();
    let mut i = 0;
    let mut end_opts = false;
    let mut output_fields: Vec<Field> = Vec::new();

    while i < args.len() {
        let a = &args[i];
        if end_opts || !a.starts_with('-') || a == "-" {
            o.files.push(a.clone());
            i += 1;
            continue;
        }
        if a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let need_arg = |i: &mut usize, inline: &Option<String>| -> String {
                if let Some(v) = inline {
                    return v.clone();
                }
                *i += 1;
                if *i >= args.len() {
                    usage_err(&format!("option '--{name}' requires an argument"));
                }
                args[*i].clone()
            };
            match name {
                "all" => o.show_all = true,
                "inodes" => {
                    if o.header_mode == HeaderMode::Output {
                        usage_err("options -i and --output are mutually exclusive");
                    }
                    o.header_mode = HeaderMode::Inodes;
                }
                "human-readable" => {
                    o.human_opts = 16 | 128 | 32;
                    o.output_block_size = 1;
                }
                "si" => {
                    o.human_opts = 16 | 128;
                    o.output_block_size = 1;
                }
                "local" => o.show_local = true,
                "portability" => {
                    if o.header_mode == HeaderMode::Output {
                        usage_err("options -P and --output are mutually exclusive");
                    }
                    o.posix_format = true;
                }
                "print-type" => {
                    if o.header_mode == HeaderMode::Output {
                        usage_err("options -T and --output are mutually exclusive");
                    }
                    o.print_type = true;
                }
                "sync" => o.sync = true,
                "no-sync" => o.sync = false,
                "total" => o.print_total = true,
                "type" | "exclude-type" => {
                    let v = need_arg(&mut i, &inline);
                    if name == "type" {
                        o.select.push(v);
                    } else {
                        o.exclude.push(v);
                    }
                }
                "block-size" => {
                    let v = need_arg(&mut i, &inline);
                    match humblock(Some(&v)) {
                        Ok((h, b)) => {
                            o.human_opts = h;
                            o.output_block_size = b;
                        }
                        Err(_) => fatal_arg("--block-size", &v),
                    }
                }
                "output" => {
                    if o.header_mode == HeaderMode::Inodes {
                        usage_err("options -i and --output are mutually exclusive");
                    }
                    if o.posix_format && o.header_mode == HeaderMode::Default {
                        usage_err("options -P and --output are mutually exclusive");
                    }
                    if o.print_type {
                        usage_err("options -T and --output are mutually exclusive");
                    }
                    o.header_mode = HeaderMode::Output;
                    if let Some(v) = inline {
                        for name in v.split(',') {
                            match Field::from_arg(name) {
                                Some(f) => {
                                    if output_fields.contains(&f) {
                                        usage_err(&format!(
                                            "option --output: field \u{2018}{}\u{2019} used more than once",
                                            f.arg_name()
                                        ));
                                    }
                                    output_fields.push(f);
                                }
                                None => usage_err(&format!(
                                    "option --output: field \u{2018}{}\u{2019} unknown",
                                    name
                                )),
                            }
                        }
                    }
                }
                "help" => {
                    println!("{USAGE}");
                    std::process::exit(0);
                }
                "version" => {
                    println!("df (SigmaOS) 0.1.0");
                    std::process::exit(0);
                }
                _ => usage_err(&format!("unrecognized option '--{name}'")),
            }
            i += 1;
            continue;
        }
        // short options bundle
        let chars: Vec<char> = a[1..].chars().collect();
        let mut j = 0;
        while j < chars.len() {
            let c = chars[j];
            match c {
                'a' => o.show_all = true,
                'l' => o.show_local = true,
                'P' => {
                    if o.header_mode == HeaderMode::Output {
                        usage_err("options -P and --output are mutually exclusive");
                    }
                    o.posix_format = true;
                }
                'T' => {
                    if o.header_mode == HeaderMode::Output {
                        usage_err("options -T and --output are mutually exclusive");
                    }
                    o.print_type = true;
                }
                'v' => {}
                'h' => {
                    o.human_opts = 16 | 128 | 32;
                    o.output_block_size = 1;
                }
                'H' => {
                    o.human_opts = 16 | 128;
                    o.output_block_size = 1;
                }
                'k' => {
                    o.human_opts = 0;
                    o.output_block_size = 1024;
                }
                'm' => {
                    o.human_opts = 0;
                    o.output_block_size = 1024 * 1024;
                }
                'i' => {
                    if o.header_mode == HeaderMode::Output {
                        usage_err("options -i and --output are mutually exclusive");
                    }
                    o.header_mode = HeaderMode::Inodes;
                }
                'B' | 't' | 'x' | 'F' => {
                    // arg is rest of token or next argv
                    let rest: String = chars[j + 1..].iter().collect();
                    let val = if !rest.is_empty() {
                        rest
                    } else {
                        i += 1;
                        if i >= args.len() {
                            usage_err(&format!("option requires an argument -- '{c}'"));
                        }
                        args[i].clone()
                    };
                    match c {
                        'B' => match humblock(Some(&val)) {
                            Ok((h, b)) => {
                                o.human_opts = h;
                                o.output_block_size = b;
                            }
                            Err(_) => fatal_arg("-B", &val),
                        },
                        't' | 'F' => o.select.push(val),
                        'x' => o.exclude.push(val),
                        _ => unreachable!(),
                    }
                    break;
                }
                _ => usage_err(&format!("invalid option -- '{c}'")),
            }
            j += 1;
        }
        i += 1;
    }

    if o.header_mode == HeaderMode::Output {
        o.output_fields = output_fields;
    }

    // select/exclude conflict
    for s in &o.select {
        if o.exclude.iter().any(|e| e == s) {
            eprintln!(
                "df: file system type \u{2018}{}\u{2019} both selected and excluded",
                s
            );
            return Err(1);
        }
    }

    // resolve human/block-size defaults
    if o.human_opts == -1 {
        if o.posix_format {
            o.human_opts = 0;
            o.output_block_size = if env::var_os("POSIXLY_CORRECT").is_some() {
                512
            } else {
                1024
            };
        } else {
            // DF_BLOCK_SIZE env, else BLOCK_SIZE/BLOCKSIZE/default
            let spec = env::var("DF_BLOCK_SIZE").ok();
            match humblock(spec.as_deref()) {
                Ok((h, b)) => {
                    o.human_opts = h;
                    o.output_block_size = b;
                }
                Err(_) => {
                    o.human_opts = 0;
                    o.output_block_size = if env::var_os("POSIXLY_CORRECT").is_some() {
                        512
                    } else {
                        1024
                    };
                }
            }
        }
    }

    // final header mode
    if o.header_mode == HeaderMode::Inodes || o.header_mode == HeaderMode::Output {
        // keep
    } else if o.human_opts & 16 != 0 {
        o.header_mode = HeaderMode::Human;
    } else if o.posix_format {
        o.header_mode = HeaderMode::Posix;
    }

    Ok(o)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(c) => return ExitCode::from(c as u8),
    };
    let (out, err, code) = run(&opts);
    eprint!("{err}");
    print!("{out}");
    ExitCode::from(code as u8)
}
