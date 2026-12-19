use pr_gate::{compare, parse, to_sarif, Policy};
use std::env;
use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;

const HELP: &str = "\
pr-gate BASE HEAD [--config FILE] [--format json|sarif|html] [--out FILE]

BASE, HEAD     Trusted base scan and candidate SARIF 2.1.0 files. Use - for one stream.
--config FILE  Read a trusted JSON policy. Default threshold is warning.
--format       Full review as JSON (default), HTML, or blocking findings as SARIF
--out FILE     Create a new file instead of writing to stdout
-h, --help     Print help
-V, --version  Print version

Exit codes: 0 pass, 1 policy block, 2 input or output failure.";

fn read(path: &str, limit: u64) -> Result<Vec<u8>, String> {
    let source: Box<dyn Read> = if path == "-" {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(path).map_err(|e| format!("{path:?}: {e}"))?)
    };
    let mut buf = Vec::new();
    source
        .take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{path:?}: {e}"))?;
    if buf.len() as u64 > limit {
        return Err(format!("{path:?} exceeds {limit} bytes"));
    }
    Ok(buf)
}

fn run() -> Result<bool, String> {
    let mut args = env::args_os()
        .skip(1)
        .map(|a| a.into_string().map_err(|_| "arguments must be UTF-8"));
    let mut files = Vec::new();
    let (mut config, mut output, mut format) = (None, None, None);
    while let Some(arg) = args.next() {
        let arg = arg?;
        let slot = match arg.as_str() {
            "-h" | "--help" => {
                writeln!(io::stdout(), "{HELP}").map_err(|e| e.to_string())?;
                return Ok(true);
            }
            "-V" | "--version" => {
                writeln!(io::stdout(), "pr-gate {}", env!("CARGO_PKG_VERSION"))
                    .map_err(|e| e.to_string())?;
                return Ok(true);
            }
            "--config" => &mut config,
            "--out" => &mut output,
            "--format" => &mut format,
            _ if arg == "-" || !arg.starts_with('-') => {
                files.push(arg);
                continue;
            }
            _ => return Err(format!("unknown option {arg:?}")),
        };
        if slot.is_some() {
            return Err(format!("duplicate option {arg}"));
        }
        let value = args
            .next()
            .transpose()?
            .filter(|s| !s.is_empty() && !s.starts_with('-'))
            .ok_or_else(|| format!("missing value after {arg}"))?;
        *slot = Some(value);
    }
    let [base, head] = files.as_slice() else {
        return Err(HELP.into());
    };
    if base == "-" && head == "-" {
        return Err("only one report may come from stdin".into());
    }
    let format = format.as_deref().unwrap_or("json");
    if !matches!(format, "json" | "sarif" | "html") {
        return Err("expected --format json, sarif or html".into());
    }
    let policy = if let Some(path) = config {
        let bytes = read(&path, 65536)?;
        let data = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
        serde_json::from_slice(data).map_err(|e| format!("config: {e}"))?
    } else {
        Policy::default()
    };
    let load =
        |path: &str| parse(&read(path, 32 * 1024 * 1024)?).map_err(|e| format!("{path:?}: {e}"));
    let report = compare(&load(base)?, &load(head)?, &policy)?;
    let mut data = match format {
        "sarif" => serde_json::to_string_pretty(&to_sarif(&report)),
        _ => serde_json::to_string_pretty(&report),
    }
    .map_err(|e| e.to_string())?;
    if format == "html" {
        // Escaping '<' keeps arbitrary messages inside the inert JSON script.
        data =
            include_str!("report.html").replace("__REVIEW_DATA__", &data.replace('<', "\\u003c"));
    } else {
        data.push('\n');
    }
    if let Some(path) = output {
        File::create_new(&path)
            .and_then(|mut f| f.write_all(data.as_bytes()))
            .map_err(|e| format!("{path:?}: {e}"))?;
    } else {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(data.as_bytes())
            .and_then(|()| stdout.flush())
            .map_err(|e| e.to_string())?;
    }
    Ok(report.passed)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("pr-gate: {err}");
            ExitCode::from(2)
        }
    }
}
