use std::path::PathBuf;
use bamarc::{Entry, Options, BamArc};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("create") if args.len() >= 3 => {
            let output = &args[1];
            let mut builder = match BamArc::create(output) {
                Ok(b) => b,
                Err(e) => { eprintln!("{e}"); std::process::exit(1); }
            };
            for input in &args[2..] {
                builder = match builder.add_path(input) {
                    Ok(b) => b,
                    Err(e) => { eprintln!("{e}"); std::process::exit(1); }
                };
            }
            builder.finish()
        }
        Some("extract") if args.len() >= 3 => {
            let mut options = Options::default();
            if let Some(pw) = args.iter().find_map(|a| a.strip_prefix("--password=")) {
                options.password = Some(bamarc::Password::new(pw));
            }
            BamArc::extract_with(&args[1], &args[2], &options).map(|entries| {
                println!("extracted {} entries", entries.len());
            })
        }
        Some("list") if args.len() >= 2 => {
            BamArc::list(&args[1]).map(|entries| print_entries(&entries))
        }
        Some("split") if args.len() >= 3 => {
            let mb = args[2].parse::<u64>().unwrap_or(1);
            BamArc::split(&args[1], bamarc::Volume::mb(mb)).map(|parts| {
                for part in parts { println!("{}", part.display()); }
            })
        }
        _ => {
            eprintln!("usage: bamarc <create|extract|list|split> ...");
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn print_entries(entries: &[Entry]) {
    for entry in entries {
        println!("{:>12}  {:>12}  {}", entry.size, entry.compressed_size, entry.path.display());
    }
}
