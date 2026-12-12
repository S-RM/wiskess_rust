//! Collect - takes a velociraptor triage collection of a mounted drive, folder or disk image.
//!
//! The source is remapped with a velociraptor dead disk remapping, so it appears to the
//! `Windows.Triage.Targets` artefact as a Windows host with the drive on the chosen letter
//! (default `C:`). The zip is therefore the same layout as a live velociraptor collection,
//! i.e. `uploads/auto/C%3A/...` and `uploads/ntfs/%5C%5C.%5CC%3A/...`.
//!
//! Sources:
//! * disk image (raw/dd/img, E01, VMDK, VHDX), partition image or block device - read by velociraptor's
//!   own NTFS parser, finding the Windows partition, so the NTFS system files ($MFT, $J, $LogFile) are collected.
//! * Windows drive letter, i.e. `E:` - read with the raw NTFS accessor `\\.\E:`, also getting the NTFS system files.
//! * folder, i.e. a Linux mount point - if it is the root of an NTFS mount with a readable device, the device
//!   is used, otherwise the folder is read as files and the NTFS system files can't be collected.

use crate::ops::file_ops::{file_exists_overwrite, log_msg, make_folders};
use crate::whipped::whip_velo::find_velo_bin;

use anyhow::{bail, Context, Result};
use chrono::Utc;
use std::env;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The velociraptor artefact that collects the files, the successor of `Windows.KapeFiles.Targets`
pub const TRIAGE_ARTIFACT: &str = "Windows.Triage.Targets";

/// Where velociraptor publishes the triage artefacts, as they aren't built in from v0.75.
/// Ref: <https://triage.velocidex.com/docs/>
pub const TRIAGE_DEFS_URL: &str = "https://triage.velocidex.com/artifacts/Velociraptor_Triage_v0.1.zip";

/// The targets collected by default, the same as `config/windows/collect.yaml`
pub const DEFAULT_TARGETS: [&str; 6] = ["_KapeTriage", "_SANS_Triage", "LogFiles", "Notepad", "ServerTriage", "Exchange"];

/// The name of the collection zip in the output folder
pub const COLLECTION_ZIP: &str = "velo_collection.zip";

/// Filesystem types of an NTFS mount on Linux: kernel ntfs3, old kernel ntfs and ntfs-3g (fuseblk)
const NTFS_FS_TYPES: [&str; 3] = ["ntfs", "ntfs3", "fuseblk"];

/// The arguments of the collect command
pub struct CollectArgs {
    /// mounted drive, folder or disk image to collect from
    pub data_source: String,
    /// folder where the collection zip, remapping and log are stored
    pub out_path: PathBuf,
    /// the drive letter the data source appears as in the collection, i.e. `C:`
    pub drive_letter: String,
    /// the hostname recorded in the collection, blank uses the name of the data source
    pub hostname: String,
    /// the velociraptor triage targets to collect
    pub targets: Vec<String>,
    /// folder of the velociraptor artefact definitions, downloaded to the tools folder if not set
    pub definitions: Option<PathBuf>,
    /// the wiskess tools folder
    pub tool_path: PathBuf,
    /// no prompts for user input
    pub silent: bool,
}

/// What the data source is, which decides how velociraptor reads it
#[derive(Debug, PartialEq)]
pub enum SourceKind {
    /// a disk image, partition image or block device, read with velociraptor's NTFS parser
    Image(PathBuf),
    /// a Windows drive letter, i.e. `E:`, read with the raw NTFS accessor
    WinDrive(String),
    /// a folder of files, the NTFS system files can't be read
    Directory(PathBuf),
}

/// normalise_drive_letter turns a drive letter into the form `C:`
/// # Arguments
/// * `letter` - the drive letter, i.e. `c`, `C:` or `C:\`
pub fn normalise_drive_letter(letter: &str) -> Result<String> {
    let trimmed = letter.trim().trim_end_matches(['\\', '/']).trim_end_matches(':');
    let mut chars = trimmed.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_alphabetic() => Ok(format!("{}:", c.to_ascii_uppercase())),
        _ => bail!("'{letter}' is not a drive letter, i.e. C:"),
    }
}

/// parse_win_drive says if the data source is a bare Windows drive, i.e. `E:` or `E:\`, returning `E:`
pub fn parse_win_drive(data_source: &str) -> Option<String> {
    let trimmed = data_source.trim().trim_end_matches(['\\', '/']);
    if trimmed.len() == 2 && trimmed.ends_with(':') {
        normalise_drive_letter(trimmed).ok()
    } else {
        None
    }
}

/// decode_mount_field decodes the octal escapes /proc/self/mounts uses, i.e. `\040` for a space
fn decode_mount_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 4 <= bytes.len() {
            let octal = &bytes[i + 1..i + 4];
            let value = std::str::from_utf8(octal).ok().and_then(|o| u8::from_str_radix(o, 8).ok());
            if let Some(value) = value {
                out.push(value);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// mount_device finds the device of an NTFS filesystem mounted at the folder
/// # Arguments
/// * `mounts` - the contents of /proc/self/mounts
/// * `dir` - the mount point
pub fn mount_device(mounts: &str, dir: &Path) -> Option<PathBuf> {
    mounts.lines().rev().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            return None;
        }
        let device = decode_mount_field(fields[0]);
        let mount_point = decode_mount_field(fields[1]);
        let is_ntfs = NTFS_FS_TYPES.contains(&fields[2]);
        // ntfs-3g mounts show as fuseblk, the source has to be a device or image for that to be NTFS
        let is_device = device.starts_with('/');
        (is_ntfs && is_device && Path::new(&mount_point) == dir).then(|| PathBuf::from(device))
    })
}

/// classify_source decides how velociraptor reads the data source
/// # Arguments
/// * `data_source` - the mounted drive, folder or disk image
/// * `os` - the operating system, i.e. `windows` or `linux`
/// * `mounts` - the contents of /proc/self/mounts, blank if not on Linux
pub fn classify_source(data_source: &str, os: &str, mounts: &str) -> Result<SourceKind> {
    if os == "windows" {
        if let Some(drive) = parse_win_drive(data_source) {
            return Ok(SourceKind::WinDrive(drive));
        }
    }
    let path = Path::new(data_source);
    if !path.exists() {
        bail!("the data source doesn't exist: {data_source}");
    }
    if !path.is_dir() {
        return Ok(SourceKind::Image(path.to_path_buf()));
    }
    let dir = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    match mount_device(mounts, &dir) {
        // the device needs to be readable, i.e. running as root
        Some(device) if File::open(&device).is_ok() => Ok(SourceKind::Image(device)),
        _ => Ok(SourceKind::Directory(dir)),
    }
}

/// default_hostname gives a name for the collection from the data source
pub fn default_hostname(source: &SourceKind) -> String {
    let name = match source {
        SourceKind::Image(path) | SourceKind::Directory(path) => path
            .file_stem()
            .map(|stem| stem.to_string_lossy().to_string())
            .unwrap_or_default(),
        SourceKind::WinDrive(_) => String::new(),
    };
    match name.trim() {
        "" => "Virtual Host".to_string(),
        name => name.to_string(),
    }
}

/// remap_drive_letter changes the drive velociraptor's dead disk remapping mounts the source on, from `C:`
/// # Arguments
/// * `remap` - the remapping yaml made by `velociraptor deaddisk`
/// * `letter` - the drive letter, i.e. `D:`
pub fn remap_drive_letter(remap: &str, letter: &str) -> String {
    if letter == "C:" {
        return remap.to_string();
    }
    remap
        .replace(r"'\\.\C:'", &format!(r"'\\.\{letter}'"))
        .replace("prefix: 'C:'", &format!("prefix: '{letter}'"))
        .replace("prefix: C:", &format!("prefix: {letter}"))
        .replace(r"value: C:\Windows", &format!(r"value: {letter}\Windows"))
        .replace("on C: drive", &format!("on {letter} drive"))
}

/// yaml_quote single quotes a yaml string
fn yaml_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// win_drive_remap makes a remapping of a Windows drive to another drive letter, the same as
/// velociraptor's dead disk remapping, but reading the drive with the raw NTFS accessor
/// # Arguments
/// * `source` - the drive the data is on, i.e. `E:`
/// * `letter` - the drive letter it is collected as, i.e. `C:`
/// * `hostname` - the hostname recorded in the collection
pub fn win_drive_remap(source: &str, letter: &str, hostname: &str) -> String {
    let mut remap = format!(
        r#"remappings:
- type: permissions
  permissions:
  - COLLECT_CLIENT
  - FILESYSTEM_READ
  - FILESYSTEM_WRITE
  - READ_RESULTS
  - MACHINE_STATE
  - SERVER_ADMIN
  - COLLECT_SERVER
- type: impersonation
  os: windows
  hostname: {hostname}
  env:
  - key: SystemRoot
    value: {letter}\Windows
  - key: WinDir
    value: {letter}\Windows
  disabled_functions:
  - amsi
  - lookupSID
  - token
  disabled_plugins:
  - execve
  - http_client
  - users
  - certificates
  - handles
  - pslist
  - interfaces
  - modules
  - netstat
  - partitions
  - proc_dump
  - proc_yara
  - vad
  - winobj
  - wmi
"#,
        hostname = yaml_quote(hostname),
        letter = letter
    );
    for accessor in ["zip", "raw_reg", "data"] {
        remap.push_str(&format!(
            "- type: shadow\n  from:\n    accessor: {accessor}\n  \"on\":\n    accessor: {accessor}\n"
        ));
    }
    let mounts = [
        ("ntfs", format!(r"\\.\{source}"), "ntfs", format!(r"\\.\{letter}"), "ntfs"),
        ("file", source.to_string(), "file", letter.to_string(), "windows"),
        ("file", source.to_string(), "auto", letter.to_string(), "windows"),
    ];
    for (from_accessor, from_prefix, on_accessor, on_prefix, path_type) in mounts {
        remap.push_str(&format!(
            "- type: mount\n  description: {}\n  from:\n    accessor: {from_accessor}\n    prefix: {}\n    path_type: {path_type}\n  \"on\":\n    accessor: {on_accessor}\n    prefix: {}\n    path_type: {path_type}\n",
            yaml_quote(&format!("Mount drive {source} on {letter} drive")),
            yaml_quote(&from_prefix),
            yaml_quote(&on_prefix)
        ));
    }
    remap
}

/// collect_cmd_args are the velociraptor arguments to collect the triage targets with the remapping
/// # Arguments
/// * `remap` - the remapping yaml file
/// * `definitions` - the folder of the artefact definitions
/// * `out_zip` - the collection zip
/// * `targets` - the triage targets
/// * `letter` - the drive letter to collect from, i.e. `C:`
pub fn collect_cmd_args(remap: &Path, definitions: &Path, out_zip: &Path, targets: &[String], letter: &str) -> Vec<String> {
    let targets_json = serde_json::to_string(targets).unwrap_or_else(|_| "[]".to_string());
    let devices_json = serde_json::to_string(&[letter]).unwrap_or_else(|_| "[]".to_string());
    vec![
        "--nobanner".to_string(),
        "-v".to_string(),
        "--remap".to_string(), remap.display().to_string(),
        "--definitions".to_string(), definitions.display().to_string(),
        "artifacts".to_string(), "collect".to_string(), TRIAGE_ARTIFACT.to_string(),
        "--output".to_string(), out_zip.display().to_string(),
        "--args".to_string(), format!("Targets={targets_json}"),
        "--args".to_string(), format!("Devices={devices_json}"),
    ]
}

/// print_log prints the message and writes it to the log
fn print_log(msg: &str, log: &Path) {
    println!("{msg}");
    log_msg(log, msg.to_string());
}

/// run_velo runs velociraptor with the arguments, writing its output to the log
fn run_velo(velo_bin: &Path, args: &[String], log: &Path) -> Result<()> {
    log_msg(log, format!("Running: {} {}", velo_bin.display(), args.join(" ")));
    let log_out = fs::OpenOptions::new().append(true).create(true).open(log)?;
    let log_err = log_out.try_clone()?;
    let status = Command::new(velo_bin)
        .args(args)
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err))
        .status()
        .with_context(|| format!("unable to run velociraptor at {}", velo_bin.display()))?;
    if !status.success() {
        bail!("velociraptor exited with {status}, see the log {}", log.display());
    }
    Ok(())
}

/// ensure_triage_defs gets the folder of the triage artefact definitions, downloading them if needed
/// # Arguments
/// * `tool_path` - the wiskess tools folder
/// * `log` - the log file
pub fn ensure_triage_defs(tool_path: &Path, log: &Path) -> Result<PathBuf> {
    let defs = tool_path.join("velociraptor").join("artifacts");
    if defs.join(format!("{TRIAGE_ARTIFACT}.yaml")).is_file() {
        return Ok(defs);
    }
    make_folders(&defs);
    print_log(&format!("[ ] Downloading the velociraptor triage artefacts from {TRIAGE_DEFS_URL}"), log);
    let defs_zip = defs.join("Velociraptor_Triage.zip");
    let response = ureq::get(TRIAGE_DEFS_URL)
        .header("User-Agent", "wiskess")
        .call()
        .context("unable to download the velociraptor triage artefacts")?;
    let mut out = File::create(&defs_zip)?;
    io::copy(&mut response.into_body().into_reader(), &mut out)?;

    let out_flag = format!("-o{}", defs.display());
    let output = Command::new("7z")
        .args(["x", "-y", out_flag.as_str(), defs_zip.to_str().unwrap_or_default()])
        .output()
        .context("unable to run 7z to extract the velociraptor triage artefacts")?;
    log_msg(log, String::from_utf8_lossy(&output.stdout).to_string());
    if !defs.join(format!("{TRIAGE_ARTIFACT}.yaml")).is_file() {
        bail!("{TRIAGE_ARTIFACT}.yaml was not in {}", defs_zip.display());
    }
    Ok(defs)
}

/// make_remap writes the remapping of the data source to the drive letter
fn make_remap(source: &SourceKind, velo_bin: &Path, remap: &Path, letter: &str, hostname: &str, log: &Path) -> Result<()> {
    let add_arg = match source {
        SourceKind::WinDrive(drive) => {
            fs::write(remap, win_drive_remap(drive, letter, hostname))?;
            return Ok(());
        },
        SourceKind::Image(path) => format!("--add_windows_disk={}", path.display()),
        SourceKind::Directory(path) => format!("--add_windows_directory={}", path.display()),
    };
    let args = vec![
        "--nobanner".to_string(),
        "deaddisk".to_string(),
        format!("--hostname={hostname}"),
        add_arg,
        remap.display().to_string(),
    ];
    run_velo(velo_bin, &args, log)?;
    let deaddisk_remap = fs::read_to_string(remap)
        .with_context(|| format!("velociraptor didn't make the remapping {}", remap.display()))?;
    if !deaddisk_remap.contains("type: mount") {
        bail!("velociraptor didn't find a Windows partition to remap, see {}", remap.display());
    }
    fs::write(remap, remap_drive_letter(&deaddisk_remap, letter))?;
    Ok(())
}

/// check_collection confirms the zip is a velociraptor collection and counts the files uploaded
fn check_collection(out_zip: &Path, log: &Path) -> Result<usize> {
    let size = fs::metadata(out_zip).map(|m| m.len()).unwrap_or(0);
    if size == 0 {
        bail!("the collection zip is missing or empty: {}", out_zip.display());
    }
    let output = match Command::new("7z").args(["l", "-ba", "-slt", out_zip.to_str().unwrap_or_default()]).output() {
        Ok(output) => output,
        Err(error) => {
            print_log(&format!("[!] Unable to list the collection with 7z, so not checked: {error}"), log);
            return Ok(0);
        }
    };
    count_uploads(&String::from_utf8_lossy(&output.stdout))
        .with_context(|| format!("the zip doesn't have the velociraptor uploads metadata: {}", out_zip.display()))
}

/// count_uploads counts the files uploaded in a velociraptor collection, from its `7z l -slt` listing
pub fn count_uploads(listing: &str) -> Result<usize> {
    let paths: Vec<&str> = listing
        .lines()
        .filter_map(|line| line.trim_end().strip_prefix("Path = "))
        .collect();
    if !paths.contains(&"uploads.json") {
        bail!("uploads.json is missing");
    }
    Ok(paths.iter().filter(|path| path.starts_with("uploads/")).count())
}

/// run_collect takes a velociraptor triage collection of the data source
pub fn run_collect(args: CollectArgs) -> Result<PathBuf> {
    let letter = normalise_drive_letter(&args.drive_letter)?;
    make_folders(&args.out_path);
    let start = Utc::now();
    let log = args.out_path.join(format!("collect_{}.log", start.format("%Y-%m-%dT%H%M%S")));
    print_log(&format!("[ ] Collect started at {} UTC, log: {}", start.format("%Y-%m-%dT%H:%M:%S"), log.display()), &log);

    let mounts = if env::consts::OS == "linux" {
        fs::read_to_string("/proc/self/mounts").unwrap_or_default()
    } else {
        String::new()
    };
    let source = classify_source(&args.data_source, env::consts::OS, &mounts)?;
    match &source {
        SourceKind::Image(path) => print_log(&format!("[ ] Reading {} with velociraptor's NTFS parser", path.display()), &log),
        SourceKind::WinDrive(drive) => print_log(&format!(r"[ ] Reading drive {drive} with the raw NTFS accessor \\.\{drive}"), &log),
        SourceKind::Directory(path) => print_log(
            &format!("[!] {} is read as a folder of files, so the NTFS system files ($MFT, $LogFile, $UsnJrnl:$J, $Secure:$SDS) can't be collected. Use the disk image or device instead to collect them.", path.display()),
            &log
        ),
    }
    let hostname = match args.hostname.trim() {
        "" => default_hostname(&source),
        hostname => hostname.to_string(),
    };

    let velo_bin = find_velo_bin(&args.tool_path).with_context(|| format!(
        "no velociraptor binary was found in {} or on the path, please run wiskess setup", args.tool_path.display()
    ))?;
    let definitions = match &args.definitions {
        Some(definitions) => definitions.clone(),
        None => ensure_triage_defs(&args.tool_path, &log)?,
    };

    let remap = args.out_path.join("velo_remap.yaml");
    make_remap(&source, &velo_bin, &remap, &letter, &hostname, &log)?;
    print_log(&format!("[ ] Remapped the data source to {letter}, with hostname '{hostname}': {}", remap.display()), &log);

    let out_zip = args.out_path.join(COLLECTION_ZIP);
    file_exists_overwrite(&out_zip, args.silent);
    if out_zip.exists() {
        bail!("not overwriting the collection {}", out_zip.display());
    }
    print_log(&format!("[ ] Collecting {TRIAGE_ARTIFACT} targets {} to {}", args.targets.join(","), out_zip.display()), &log);
    let collect_args = collect_cmd_args(&remap, &definitions, &out_zip, &args.targets, &letter);
    run_velo(&velo_bin, &collect_args, &log)?;

    let uploads = check_collection(&out_zip, &log)?;
    let end = Utc::now();
    print_log(&format!(
        "[+] Collected {uploads} uploaded files to {} at {} UTC, taking {} seconds",
        out_zip.display(), end.format("%Y-%m-%dT%H:%M:%S"), (end - start).num_seconds()
    ), &log);
    Ok(out_zip)
}
