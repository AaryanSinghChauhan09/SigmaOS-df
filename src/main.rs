#![forbid(unsafe_code)]
use sigmaos_df::{collect, human};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "--version") {
        println!("Usage: df [OPTION]... [FILE]...\n\nShow information about the file system disk space usage.\n\n  -B, --block-size=SIZE   scale sizes by SIZE before printing them\n  -h, --human-readable    print sizes in powers of 1024\n  -H, --si                print sizes in powers of 1000\n  -k                    print sizes in 1K blocks\n  -m                    print sizes in 1M blocks\n  -T, --print-type        print the file system type\n  -t, --type=TYPE         limit listing to file systems of TYPE\n  -P, --portability       use POSIX output format\n      --total              produce a grand total\n  -x, --exclude-type=TYPE  limit listing to file systems not of TYPE\n      --help        display this help and exit\n      --version     output version information and exit");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version") {
        println!("df (SigmaOS) 0.1.0");
        return ExitCode::SUCCESS;
    }
    let human_readable = args
        .iter()
        .any(|a| a == "-h" || a == "--human-readable" || a == "-H" || a == "--si");
    let entries = collect();
    println!("Filesystem     Size  Used Avail Use% Mounted on");
    for e in &entries {
        let (sz, us, av) = if human_readable {
            (human(e.size), human(e.used), human(e.avail))
        } else {
            (
                format!("{}", e.size / 1024),
                format!("{}", e.used / 1024),
                format!("{}", e.avail / 1024),
            )
        };
        println!(
            "{:<12} {:>6} {:>6} {:>6} {:>4}% {}",
            e.fs, sz, us, av, e.use_pct, e.mount
        );
    }
    ExitCode::SUCCESS
}
