use pico2_kes_agent::flash;
use std::path::{Path, PathBuf};

fn parse_firmware_args(args: &[String]) -> Result<(Option<PathBuf>, Option<PathBuf>), String> {
    let mut firmware_dir = None;
    let mut uf2_path = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--firmware-dir" | "--bundle" => {
                if firmware_dir.is_some() {
                    return Err("duplicate --firmware-dir option".into());
                }
                let dir = args
                    .get(idx + 1)
                    .ok_or_else(|| format!("{} requires a directory path", args[idx]))?;
                firmware_dir = Some(PathBuf::from(dir));
                idx += 2;
            }
            opt if opt.starts_with('-') => {
                return Err(format!("unknown option: {opt}"));
            }
            positional => {
                if uf2_path.is_some() {
                    return Err(format!("unexpected extra argument: {positional}"));
                }
                uf2_path = Some(PathBuf::from(positional));
                idx += 1;
            }
        }
    }
    Ok((firmware_dir, uf2_path))
}

fn parse_wipe_args(args: &[String]) -> Result<(String, bool), String> {
    let mut serial: Option<String> = None;
    let mut yes = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--serial" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "wipe option --serial requires a value".to_owned())?;
            if serial.replace(val.clone()).is_some() {
                return Err("duplicate --serial option for wipe".into());
            }
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--serial=") {
            if serial.replace(val.to_owned()).is_some() {
                return Err("duplicate --serial option for wipe".into());
            }
            i += 1;
        } else if matches!(arg, "--yes" | "-y") {
            yes = true;
            i += 1;
        } else if arg.starts_with('-') {
            return Err(format!("unknown wipe option: {arg}"));
        } else {
            return Err(format!("unexpected wipe argument: {arg}"));
        }
    }
    let serial = serial.ok_or_else(|| "wipe requires --serial <16-hex>".to_owned())?;
    Ok((serial, yes))
}

fn parse_otp_args(args: &[String]) -> Result<(String, String, PathBuf), String> {
    let mut serial: Option<String> = None;
    let mut stage_flag: Option<String> = None;
    let mut positionals: Vec<&str> = Vec::new();
    let mut after_double_dash = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if after_double_dash {
            positionals.push(arg);
            i += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            i += 1;
        } else if arg == "--serial" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "otp option --serial requires a value".to_owned())?;
            if serial.replace(val.clone()).is_some() {
                return Err("duplicate --serial option for otp".into());
            }
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--serial=") {
            if serial.replace(val.to_owned()).is_some() {
                return Err("duplicate --serial option for otp".into());
            }
            i += 1;
        } else if arg == "--stage" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "otp option --stage requires a value".to_owned())?;
            if stage_flag.replace(val.clone()).is_some() {
                return Err("duplicate --stage option for otp".into());
            }
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--stage=") {
            if stage_flag.replace(val.to_owned()).is_some() {
                return Err("duplicate --stage option for otp".into());
            }
            i += 1;
        } else if arg.starts_with('-') {
            return Err(format!("unknown otp option: {arg}"));
        } else {
            positionals.push(arg);
            i += 1;
        }
    }

    let (stage, json_str) = if let Some(st) = stage_flag {
        match positionals.as_slice() {
            [json] => (st, *json),
            [] => return Err("otp requires <json_path>".into()),
            [_, extra, ..] => return Err(format!("unexpected otp argument: {extra}")),
        }
    } else {
        match positionals.as_slice() {
            [st, json] => ((*st).to_owned(), *json),
            [] => return Err("otp requires <stage> and <json_path>".into()),
            [_] => return Err("otp requires <json_path>".into()),
            [_, _, extra, ..] => return Err(format!("unexpected otp argument: {extra}")),
        }
    };
    let serial = serial.ok_or_else(|| "otp requires --serial <16-hex>".to_owned())?;
    Ok((serial, stage, PathBuf::from(json_str)))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        println!(
            "p2kes-flash - Pico 2 Firmware Flasher\n\n\
             USAGE:\n  \
             p2kes-flash verify [--firmware-dir DIR] [UF2]\n  \
             p2kes-flash flash [--firmware-dir DIR] [UF2]\n  \
             p2kes-flash wipe --serial <HEX> [--yes]\n  \
             p2kes-flash otp --serial <HEX> <prepare|enable|lock> [--] <OTP_JSON>\n  \
             p2kes-flash --version [--json]"
        );
        return;
    }
    if args[0] == "--version" {
        let json = args.iter().any(|a| a == "--json");
        let _ = pico2_kes_agent::build_info::write_version(std::io::stdout(), "p2kes-flash", json);
        return;
    }

    let res: Result<(), String> = match args[0].as_str() {
        "verify" => match parse_firmware_args(&args[1..]) {
            Ok((Some(dir), uf2)) => flash::cmd_verify(&dir, uf2.as_deref()),
            Ok((None, None)) => flash::cmd_verify(Path::new(flash::DEFAULT_FIRMWARE_DIR), None),
            Ok((None, Some(path))) => {
                if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                    flash::cmd_verify(&path, None)
                } else {
                    let dir = flash::manifest_dir_for_uf2(&path);
                    flash::cmd_verify(&dir, Some(&path))
                }
            }
            Err(e) => Err(e),
        },
        "flash" => match parse_firmware_args(&args[1..]) {
            Ok((Some(dir), uf2)) => flash::cmd_flash_from_dir(&dir, uf2.as_deref()),
            Ok((None, None)) => {
                let staged_uf2 = flash::default_staged_uf2();
                flash::cmd_flash_from_dir(Path::new(flash::DEFAULT_FIRMWARE_DIR), Some(&staged_uf2))
            }
            Ok((None, Some(uf2))) => flash::cmd_flash(&uf2),
            Err(e) => Err(e),
        },
        "wipe" => parse_wipe_args(&args[1..]).and_then(|(serial, yes)| {
            flash::picotool::wipe_device(&flash::default_picotool(), &serial, yes)
        }),
        "otp" => parse_otp_args(&args[1..]).and_then(|(serial, stage, json)| {
            flash::picotool::otp_stage(&flash::default_picotool(), &serial, &stage, &json)
        }),
        other => Err(format!("unknown subcommand: {other}")),
    };
    if let Err(err) = res {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
