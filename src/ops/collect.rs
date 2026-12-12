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

use crate::ops::file_ops::{log_msg, make_folders};
use crate::whipped::whip_velo::find_velo_bin;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use indicatif::{HumanBytes, HumanDuration, ProgressBar, ProgressStyle};
use regex::Regex;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// The velociraptor artefact that collects the files, the successor of `Windows.KapeFiles.Targets`
pub const TRIAGE_ARTIFACT: &str = "Windows.Triage.Targets";

/// Where velociraptor publishes the triage artefacts, as they aren't built in from v0.75.
/// Ref: <https://triage.velocidex.com/docs/>
pub const TRIAGE_DEFS_URL: &str = "https://triage.velocidex.com/artifacts/Velociraptor_Triage_v0.1.zip";

/// The targets collected by default, the same as `config/windows/collect.yaml`
pub const DEFAULT_TARGETS: [&str; 6] = ["_KapeTriage", "_SANS_Triage", "LogFiles", "Notepad", "ServerTriage", "Exchange"];

/// The format of the time in the collection name, UTC and without colons so it is a valid Windows file name
pub const COLLECTION_TIME_FMT: &str = "%Y-%m-%dT%H_%M_%SZ";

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
    // velociraptor reads the path, so keep it absolute but not canonical on Windows, which adds the `\\?\` prefix
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    if !path.is_dir() {
        return Ok(SourceKind::Image(absolute));
    }
    // the mount points in /proc/self/mounts are canonical, so resolve any symlinks to match them
    let dir = match os {
        "linux" => path.canonicalize().unwrap_or(absolute),
        _ => absolute,
    };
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

/// collection_name gives the name of the collection, `Collection-<hostname>-<UTC datetime>`, the same as
/// a velociraptor offline collector. Characters that can't be in a file name are replaced with `_`
/// # Arguments
/// * `hostname` - the hostname recorded in the collection
/// * `time` - the time the collection started
pub fn collection_name(hostname: &str, time: &DateTime<Utc>) -> String {
    let safe_hostname: String = hostname
        .trim()
        .chars()
        .map(|c| match c {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_whitespace() || c.is_control() => '_',
            c => c,
        })
        .collect();
    format!("Collection-{safe_hostname}-{}", time.format(COLLECTION_TIME_FMT))
}

/// What velociraptor's verbose output says about the progress of a collection
#[derive(Debug, PartialEq)]
pub enum VeloEvent {
    /// started collecting a source of the artefact
    Source(String),
    /// the number of files matched by the targets, which are then uploaded
    Matched(u64),
    /// a file is being uploaded into the zip
    Upload { path: String, bytes: u64 },
    /// all files are uploaded, the zip is being written
    UploadsDone,
}

/// parse_velo_line gets the progress of a collection from a line of velociraptor's verbose output
pub fn parse_velo_line(line: &str) -> Option<VeloEvent> {
    static UPLOAD: OnceLock<Regex> = OnceLock::new();
    static COLLECTED: OnceLock<Regex> = OnceLock::new();
    static SOURCE: OnceLock<Regex> = OnceLock::new();
    let upload = UPLOAD.get_or_init(|| Regex::new(r"Collecting file (.+) into .+ \((\d+) bytes\)").unwrap());
    let collected = COLLECTED.get_or_init(|| Regex::new(r"Collected (\d+) rows for [^/\s]+/(\S+)").unwrap());
    let source = SOURCE.get_or_init(|| Regex::new(r"Starting collection of [^/\s]+/(\S+)").unwrap());

    if let Some(caps) = upload.captures(line) {
        return Some(VeloEvent::Upload { path: caps[1].to_string(), bytes: caps[2].parse().unwrap_or(0) });
    }
    if let Some(caps) = collected.captures(line) {
        return match &caps[2] {
            "All_Matches_Metadata" => Some(VeloEvent::Matched(caps[1].parse().unwrap_or(0))),
            "Uploads" => Some(VeloEvent::UploadsDone),
            _ => None,
        };
    }
    source.captures(line).map(|caps| VeloEvent::Source(caps[1].to_string()))
}

/// CollectProgress shows the progress of a collection: searching for files, then a bar of the files
/// uploaded out of those matched, then writing the zip
pub struct CollectProgress {
    pb: ProgressBar,
    files: u64,
    bytes: u64,
    searching: bool,
}

impl CollectProgress {
    pub fn new() -> Self {
        let pb = ProgressBar::new_spinner();
        pb.set_style(Self::spinner_style());
        pb.enable_steady_tick(Duration::from_millis(120));
        pb.set_message("Searching for files to collect...");
        CollectProgress { pb, files: 0, bytes: 0, searching: true }
    }

    fn spinner_style() -> ProgressStyle {
        ProgressStyle::with_template("[{elapsed_precise}] {spinner:.magenta} {msg}").unwrap()
    }

    fn bar_style() -> ProgressStyle {
        ProgressStyle::with_template("[{elapsed_precise}] [{bar:40.magenta/blue}] {pos}/{len} files {msg}")
            .unwrap()
            .progress_chars("=> ")
    }

    /// show_bar changes the spinner to a bar of the files uploaded
    fn show_bar(&mut self, len: u64) {
        if self.searching {
            self.searching = false;
            self.pb.set_style(Self::bar_style());
            self.pb.set_message("");
        }
        self.pb.set_length(len);
    }

    /// files and bytes uploaded so far
    pub fn totals(&self) -> (u64, u64) {
        (self.files, self.bytes)
    }

    pub fn update(&mut self, event: VeloEvent) {
        match event {
            VeloEvent::Source(name) => if self.searching {
                self.pb.set_message(format!("Searching for files to collect... ({name})"));
            },
            VeloEvent::Matched(count) => self.show_bar(count.max(self.files)),
            VeloEvent::Upload { path, bytes } => {
                self.files += 1;
                self.bytes += bytes;
                // the matches are an estimate, as signed binaries are dropped and adaptive targets added
                let len = self.pb.length().unwrap_or(0).max(self.files);
                self.show_bar(len);
                self.pb.set_position(self.files);
                self.pb.set_message(format!("{} | {}", HumanBytes(self.bytes), tail_chars(&path, 60)));
            },
            VeloEvent::UploadsDone => {
                self.searching = false;
                self.pb.set_style(Self::spinner_style());
                self.pb.set_message(format!("Writing the zip, {} files ({})...", self.files, HumanBytes(self.bytes)));
            },
        }
    }

    /// finish removes the progress from the terminal, so the next message is on its own line
    pub fn finish(&self) {
        self.pb.finish_and_clear();
    }
}

/// tail_chars keeps the end of a long path, which has the file name
fn tail_chars(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    let tail: String = text.chars().skip(count - (max - 3)).collect();
    format!("...{tail}")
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

/// read_lines sends each line of the pipe to the channel, without failing on bytes that aren't UTF-8
fn read_lines(pipe: impl Read + Send + 'static, tx: mpsc::Sender<String>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut reader = BufReader::new(pipe);
        let mut buf = Vec::new();
        while let Ok(read) = reader.read_until(b'\n', &mut buf) {
            if read == 0 {
                break;
            }
            let line = String::from_utf8_lossy(&buf).trim_end().to_string();
            if tx.send(line).is_err() {
                break;
            }
            buf.clear();
        }
    })
}

/// run_velo_progress runs the velociraptor collection, showing its progress and writing its output to the log
fn run_velo_progress(velo_bin: &Path, args: &[String], log: &Path) -> Result<(u64, u64)> {
    let mut log_file = OpenOptions::new().append(true).create(true).open(log)?;
    writeln!(log_file, "Running: {} {}", velo_bin.display(), args.join(" "))?;
    let mut child = Command::new(velo_bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("unable to run velociraptor at {}", velo_bin.display()))?;

    let (tx, rx) = mpsc::channel();
    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        readers.push(read_lines(stdout, tx.clone()));
    }
    if let Some(stderr) = child.stderr.take() {
        readers.push(read_lines(stderr, tx.clone()));
    }
    drop(tx);

    let started = Instant::now();
    let mut progress = CollectProgress::new();
    for line in rx {
        let _ = writeln!(log_file, "{line}");
        if let Some(event) = parse_velo_line(&line) {
            progress.update(event);
        }
    }
    for reader in readers {
        let _ = reader.join();
    }
    let status = child.wait()?;
    progress.finish();
    let (files, bytes) = progress.totals();
    if !status.success() {
        bail!("velociraptor exited with {status} after collecting {files} files, see the log {}", log.display());
    }
    print_log(&format!("[ ] Velociraptor collected {files} files ({}) in {}", HumanBytes(bytes), HumanDuration(started.elapsed())), log);
    Ok((files, bytes))
}

/// le_u16 reads a little endian u16 at the offset of the zip
fn le_u16(data: &[u8], offset: usize) -> Result<u16> {
    data.get(offset..offset + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .context("the zip is truncated")
}

/// le_u32 reads a little endian u32 at the offset of the zip
fn le_u32(data: &[u8], offset: usize) -> Result<u32> {
    data.get(offset..offset + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .context("the zip is truncated")
}

/// extract_zip_yaml extracts the yaml files of a zip to the folder, reading the zip's central directory.
/// Only the file name of each entry is used, so nothing is written outside the folder.
/// # Arguments
/// * `data` - the zip
/// * `dest` - the folder the yaml files are extracted to
pub fn extract_zip_yaml(data: &[u8], dest: &Path) -> Result<Vec<PathBuf>> {
    const EOCD_SIG: u32 = 0x06054b50;
    const CENTRAL_SIG: u32 = 0x02014b50;
    const LOCAL_SIG: u32 = 0x04034b50;
    if le_u32(data, 0).ok() != Some(LOCAL_SIG) {
        bail!("not a zip file");
    }
    // the end of central directory record is in the last 22 bytes + up to 64KB of comment
    let search_from = data.len().saturating_sub(22 + 65535);
    let eocd = (search_from..data.len().saturating_sub(21))
        .rev()
        .find(|&i| le_u32(data, i).ok() == Some(EOCD_SIG))
        .context("the zip has no central directory")?;
    let entries = le_u16(data, eocd + 10)? as usize;
    let mut offset = le_u32(data, eocd + 16)? as usize;

    let mut extracted = Vec::new();
    for _ in 0..entries {
        if le_u32(data, offset)? != CENTRAL_SIG {
            bail!("the zip's central directory is corrupt");
        }
        let method = le_u16(data, offset + 10)?;
        let crc = le_u32(data, offset + 16)?;
        let comp_size = le_u32(data, offset + 20)? as usize;
        let size = le_u32(data, offset + 24)? as usize;
        let name_len = le_u16(data, offset + 28)? as usize;
        let extra_len = le_u16(data, offset + 30)? as usize;
        let comment_len = le_u16(data, offset + 32)? as usize;
        let local = le_u32(data, offset + 42)? as usize;
        let name_bytes = data.get(offset + 46..offset + 46 + name_len).context("the zip is truncated")?;
        let name = String::from_utf8_lossy(name_bytes).to_string();
        offset += 46 + name_len + extra_len + comment_len;

        let file_name = Path::new(&name.replace('\\', "/"))
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_default();
        if !file_name.to_lowercase().ends_with(".yaml") {
            continue;
        }
        if le_u32(data, local)? != LOCAL_SIG {
            bail!("the zip entry {name} is corrupt");
        }
        let data_start = local + 30 + le_u16(data, local + 26)? as usize + le_u16(data, local + 28)? as usize;
        let compressed = data.get(data_start..data_start + comp_size).context("the zip is truncated")?;
        let content = match method {
            0 => compressed.to_vec(),
            8 => {
                let mut content = Vec::with_capacity(size);
                flate2::read::DeflateDecoder::new(compressed).read_to_end(&mut content)?;
                content
            },
            _ => bail!("the zip entry {name} uses unsupported compression method {method}"),
        };
        if content.len() != size || crc32fast::hash(&content) != crc {
            bail!("the zip entry {name} failed its size or CRC check");
        }
        let out_file = dest.join(&file_name);
        fs::write(&out_file, content)?;
        extracted.push(out_file);
    }
    Ok(extracted)
}

/// describe_download says what was downloaded, to help when it isn't the zip, i.e. a proxy's block page
fn describe_download(data: &[u8], content_type: &str) -> String {
    let start: String = String::from_utf8_lossy(&data[..data.len().min(200)])
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!("{} bytes of content type '{content_type}', starting: {}", data.len(), start.trim())
}

/// ensure_triage_defs gets the folder of the triage artefact definitions, downloading them if needed
/// # Arguments
/// * `tool_path` - the wiskess tools folder
/// * `log` - the log file
pub fn ensure_triage_defs(tool_path: &Path, log: &Path) -> Result<PathBuf> {
    let defs = tool_path.join("velociraptor").join("artifacts");
    let artifact_file = defs.join(format!("{TRIAGE_ARTIFACT}.yaml"));
    if artifact_file.is_file() {
        return Ok(defs);
    }
    make_folders(&defs);
    print_log(&format!("[ ] Downloading the velociraptor triage artefacts from {TRIAGE_DEFS_URL}"), log);
    let manual_fix = format!(
        "download {TRIAGE_DEFS_URL} in a browser, extract {TRIAGE_ARTIFACT}.yaml to {} (or another folder and pass it with --definitions) and run collect again",
        defs.display()
    );
    let response = ureq::get(TRIAGE_DEFS_URL)
        .header("User-Agent", "wiskess")
        .call()
        .with_context(|| format!("unable to download the velociraptor triage artefacts, {manual_fix}"))?;
    let content_type = response.headers().get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut data = Vec::new();
    response.into_body().into_reader().read_to_end(&mut data)?;
    log_msg(log, format!("Downloaded {} bytes of content type '{content_type}'", data.len()));

    let extracted = extract_zip_yaml(&data, &defs).with_context(|| format!(
        "the download was not the velociraptor triage artefacts zip ({}), {manual_fix}",
        describe_download(&data, &content_type)
    ))?;
    for file in &extracted {
        log_msg(log, format!("Extracted {}", file.display()));
    }
    if !artifact_file.is_file() {
        bail!("{TRIAGE_ARTIFACT}.yaml was not in the download from {TRIAGE_DEFS_URL}, {manual_fix}");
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

/// check_collection confirms the zip is a velociraptor collection and counts the files uploaded,
/// None if 7z isn't available to list it
fn check_collection(out_zip: &Path, log: &Path) -> Result<Option<usize>> {
    let size = fs::metadata(out_zip).map(|m| m.len()).unwrap_or(0);
    if size == 0 {
        bail!("the collection zip is missing or empty: {}", out_zip.display());
    }
    let output = match Command::new("7z").args(["l", "-ba", "-slt", out_zip.to_str().unwrap_or_default()]).output() {
        Ok(output) => output,
        Err(error) => {
            print_log(&format!("[!] Unable to list the collection with 7z, so its contents weren't checked: {error}"), log);
            return Ok(None);
        }
    };
    count_uploads(&String::from_utf8_lossy(&output.stdout))
        .map(Some)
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
    let start = Utc::now();
    let mounts = if env::consts::OS == "linux" {
        fs::read_to_string("/proc/self/mounts").unwrap_or_default()
    } else {
        String::new()
    };
    let source = classify_source(&args.data_source, env::consts::OS, &mounts)?;
    let hostname = match args.hostname.trim() {
        "" => default_hostname(&source),
        hostname => hostname.to_string(),
    };

    // the zip, remapping and log share the name, so collections in the same folder don't overwrite each other
    make_folders(&args.out_path);
    let name = collection_name(&hostname, &start);
    let out_zip = args.out_path.join(format!("{name}.zip"));
    let remap = args.out_path.join(format!("{name}.remap.yaml"));
    let log = args.out_path.join(format!("{name}.log"));
    if out_zip.exists() {
        bail!("not overwriting the collection {}", out_zip.display());
    }
    print_log(&format!("[ ] Collect started at {} UTC, log: {}", start.format("%Y-%m-%dT%H:%M:%SZ"), log.display()), &log);
    match &source {
        SourceKind::Image(path) => print_log(&format!("[ ] Reading {} with velociraptor's NTFS parser", path.display()), &log),
        SourceKind::WinDrive(drive) => print_log(&format!(r"[ ] Reading drive {drive} with the raw NTFS accessor \\.\{drive}"), &log),
        SourceKind::Directory(path) => print_log(
            &format!("[!] {} is read as a folder of files, so the NTFS system files ($MFT, $LogFile, $UsnJrnl:$J, $Secure:$SDS) can't be collected. Use the disk image or device instead to collect them.", path.display()),
            &log
        ),
    }

    let velo_bin = find_velo_bin(&args.tool_path).with_context(|| format!(
        "no velociraptor binary was found in {} or on the path, please run wiskess setup", args.tool_path.display()
    ))?;
    let definitions = match &args.definitions {
        Some(definitions) => definitions.clone(),
        None => ensure_triage_defs(&args.tool_path, &log)?,
    };

    make_remap(&source, &velo_bin, &remap, &letter, &hostname, &log)?;
    print_log(&format!("[ ] Remapped the data source to {letter}, with hostname '{hostname}': {}", remap.display()), &log);

    print_log(&format!("[ ] Collecting {TRIAGE_ARTIFACT} targets {} to {}", args.targets.join(","), out_zip.display()), &log);
    let collect_args = collect_cmd_args(&remap, &definitions, &out_zip, &args.targets, &letter);
    let (velo_files, _) = run_velo_progress(&velo_bin, &collect_args, &log)?;

    // the files in the zip, or the files velociraptor said it collected if the zip couldn't be listed
    let uploads = check_collection(&out_zip, &log)?.unwrap_or(velo_files as usize);
    let end = Utc::now();
    print_log(&format!(
        "[+] Collected {uploads} uploaded files to {} at {} UTC, taking {} seconds",
        out_zip.display(), end.format("%Y-%m-%dT%H:%M:%SZ"), (end - start).num_seconds()
    ), &log);
    Ok(out_zip)
}
