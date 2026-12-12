#[cfg(test)]
mod tests {
    use crate::ops::collect::{self, SourceKind};
    use std::fs::{self, File};
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    /// Test drive letters are normalised to the form `C:`
    #[test]
    fn test_normalise_drive_letter() {
        for letter in ["c", "C", "c:", "C:", r"C:\", "C:/", " c: "] {
            assert_eq!(collect::normalise_drive_letter(letter).unwrap(), "C:");
        }
        for letter in ["", "CD", "1:", r"\\.\C:", "C:\\Windows"] {
            assert!(collect::normalise_drive_letter(letter).is_err(), "{letter} should be refused");
        }
    }

    /// Test a bare Windows drive is recognised, but not a folder on a drive
    #[test]
    fn test_parse_win_drive() {
        assert_eq!(collect::parse_win_drive("e:"), Some("E:".to_string()));
        assert_eq!(collect::parse_win_drive(r"E:\"), Some("E:".to_string()));
        assert_eq!(collect::parse_win_drive(r"E:\Windows"), None);
        assert_eq!(collect::parse_win_drive("/mnt/e"), None);
        assert_eq!(collect::parse_win_drive("image.E01"), None);
    }

    /// Test the device of an NTFS mount is found, including ntfs-3g (fuseblk) and escaped spaces
    #[test]
    fn test_mount_device() {
        let mounts = "\
/dev/sda1 / ext4 rw,relatime 0 0
/dev/loop0 /mnt/windows_mount fuseblk ro,relatime 0 0
/dev/nbd0p2 /mnt/win\\040disk ntfs3 ro,relatime 0 0
ewfmount /mnt/ewf fuse.ewfmount ro 0 0
C:\\134 /mnt/c 9p rw 0 0
";
        assert_eq!(collect::mount_device(mounts, Path::new("/mnt/windows_mount")), Some(PathBuf::from("/dev/loop0")));
        assert_eq!(collect::mount_device(mounts, Path::new("/mnt/win disk")), Some(PathBuf::from("/dev/nbd0p2")));
        // not NTFS, or not the mount root
        assert_eq!(collect::mount_device(mounts, Path::new("/mnt/ewf")), None);
        assert_eq!(collect::mount_device(mounts, Path::new("/mnt/c")), None);
        assert_eq!(collect::mount_device(mounts, Path::new("/mnt/windows_mount/Windows")), None);
    }

    /// Test files are images, folders without a readable NTFS device are folders and missing paths error
    #[test]
    fn test_classify_source() {
        let temp_dir = TempDir::new().unwrap();
        let image = temp_dir.path().join("host1.E01");
        File::create(&image).unwrap();
        let mount = temp_dir.path().join("mount");
        fs::create_dir(&mount).unwrap();

        let image_str = image.to_str().unwrap();
        assert_eq!(collect::classify_source(image_str, "linux", "").unwrap(), SourceKind::Image(image.clone()));

        let mount = mount.canonicalize().unwrap();
        let mount_str = mount.to_str().unwrap();
        assert_eq!(collect::classify_source(mount_str, "linux", "").unwrap(), SourceKind::Directory(mount.clone()));

        // an NTFS mount whose device can't be read falls back to reading the folder
        let mounts = format!("/dev/does_not_exist {} ntfs3 ro 0 0\n", mount.display());
        assert_eq!(collect::classify_source(mount_str, "linux", &mounts).unwrap(), SourceKind::Directory(mount.clone()));

        // an NTFS mount with a readable device uses the device
        let mounts = format!("{} {} ntfs3 ro 0 0\n", image.display(), mount.display());
        assert_eq!(collect::classify_source(mount_str, "linux", &mounts).unwrap(), SourceKind::Image(image.clone()));

        assert!(collect::classify_source(temp_dir.path().join("missing.vmdk").to_str().unwrap(), "linux", "").is_err());

        // on windows the folder isn't canonicalised, which would add the `\\?\` prefix velociraptor can't read
        #[cfg(unix)]
        {
            let link = temp_dir.path().join("link");
            std::os::unix::fs::symlink(&mount, &link).unwrap();
            let link_str = link.to_str().unwrap();
            assert_eq!(collect::classify_source(link_str, "windows", "").unwrap(), SourceKind::Directory(link.clone()));
            assert_eq!(collect::classify_source(link_str, "linux", "").unwrap(), SourceKind::Directory(mount.clone()));
        }

        // drive letters are only a drive on windows
        assert_eq!(collect::classify_source("E:", "windows", "").unwrap(), SourceKind::WinDrive("E:".to_string()));
        assert!(collect::classify_source("E:", "linux", "").is_err());
    }

    /// Test the hostname defaults to the name of the data source
    #[test]
    fn test_default_hostname() {
        assert_eq!(collect::default_hostname(&SourceKind::Image(PathBuf::from("/cases/DC01.E01"))), "DC01");
        assert_eq!(collect::default_hostname(&SourceKind::Directory(PathBuf::from("/mnt/ws02"))), "ws02");
        assert_eq!(collect::default_hostname(&SourceKind::WinDrive("E:".to_string())), "Virtual Host");
    }

    /// A part of the remapping made by `velociraptor deaddisk --add_windows_directory`
    const DEADDISK_REMAP: &str = r#"remappings:
- type: impersonation
  os: windows
  hostname: TESTHOST
  env:
  - key: SystemRoot
    value: C:\Windows
- type: mount
  description: 'Mount Directory /mnt/windows_mount on C: drive'
  from:
    accessor: file
    prefix: /mnt/windows_mount
  "on":
    accessor: ntfs
    prefix: '\\.\C:'
    path_type: ntfs
- type: mount
  from:
    accessor: file
    prefix: /mnt/windows_mount
  "on":
    accessor: auto
    prefix: 'C:'
    path_type: windows
"#;

    /// Test the deaddisk remapping is moved to another drive letter, and left alone for C:
    #[test]
    fn test_remap_drive_letter() {
        assert_eq!(collect::remap_drive_letter(DEADDISK_REMAP, "C:"), DEADDISK_REMAP);

        let remap = collect::remap_drive_letter(DEADDISK_REMAP, "D:");
        assert!(remap.contains(r"prefix: '\\.\D:'"));
        assert!(remap.contains("prefix: 'D:'"));
        assert!(remap.contains(r"value: D:\Windows"));
        assert!(!remap.contains("C:"));
        // the source of the mount is unchanged
        assert!(remap.contains("prefix: /mnt/windows_mount"));
        serde_yaml::from_str::<serde_yaml::Value>(&remap).unwrap();
    }

    /// Test the remapping of a Windows drive reads the raw NTFS device and mounts it on the drive letter
    #[test]
    fn test_win_drive_remap() {
        let remap = collect::win_drive_remap("E:", "C:", "it's host");
        let yaml: serde_yaml::Value = serde_yaml::from_str(&remap).unwrap();
        let remappings = yaml["remappings"].as_sequence().unwrap();

        let impersonation = remappings.iter().find(|r| r["type"] == "impersonation").unwrap();
        assert_eq!(impersonation["os"], "windows");
        assert_eq!(impersonation["hostname"], "it's host");

        let mounts: Vec<_> = remappings.iter().filter(|r| r["type"] == "mount").collect();
        assert_eq!(mounts.len(), 3);
        let ntfs = mounts.iter().find(|m| m["on"]["accessor"] == "ntfs").unwrap();
        assert_eq!(ntfs["from"]["accessor"], "ntfs");
        assert_eq!(ntfs["from"]["prefix"], r"\\.\E:");
        assert_eq!(ntfs["on"]["prefix"], r"\\.\C:");
        for accessor in ["file", "auto"] {
            let mount = mounts.iter().find(|m| m["on"]["accessor"] == accessor).unwrap();
            assert_eq!(mount["from"]["accessor"], "file");
            assert_eq!(mount["from"]["prefix"], "E:");
            assert_eq!(mount["on"]["prefix"], "C:");
        }
    }

    /// Test the velociraptor collect arguments pass the targets and drive as json arrays
    #[test]
    fn test_collect_cmd_args() {
        let targets: Vec<String> = collect::DEFAULT_TARGETS.map(String::from).to_vec();
        let args = collect::collect_cmd_args(
            Path::new("remap.yaml"), Path::new("defs"), Path::new("out.zip"), &targets, "C:"
        );
        let joined = args.join(" ");
        assert!(joined.contains("--remap remap.yaml --definitions defs artifacts collect Windows.Triage.Targets --output out.zip"));
        assert!(args.contains(&r#"Targets=["_KapeTriage","_SANS_Triage","LogFiles","Notepad","ServerTriage","Exchange"]"#.to_string()));
        assert!(args.contains(&r#"Devices=["C:"]"#.to_string()));
    }

    /// Test the uploaded files are counted from the 7z listing of a Windows.Triage.Targets collection
    #[test]
    fn test_count_uploads() {
        let listing = "Path = results/Windows.Triage.Targets%2FAll_Matches_Metadata.json\nSize = 2012\n\n\
Path = uploads/auto/C%3A/Windows/System32/config/SYSTEM\nSize = 7\n\n\
Path = uploads/ntfs/%5C%5C.%5CC%3A/$MFT\r\nSize = 1024\n\n\
Path = uploads.json.index\n\nPath = uploads.json\nSize = 1890\n";
        assert_eq!(collect::count_uploads(listing).unwrap(), 2);
        assert!(collect::count_uploads("Path = uploads/auto/C%3A/x\n").is_err());
    }

    /// Test the collection is named like a velociraptor offline collector, with a UTC time and a valid file name
    #[test]
    fn test_collection_name() {
        let time = chrono::DateTime::parse_from_rfc3339("2026-12-12T09:30:05+01:00").unwrap().with_timezone(&chrono::Utc);
        assert_eq!(collect::collection_name("DC01", &time), "Collection-DC01-2026-12-12T08_30_05Z");
        assert_eq!(collect::collection_name(" Virtual Host ", &time), "Collection-Virtual_Host-2026-12-12T08_30_05Z");
        assert_eq!(collect::collection_name("a\\b/c:d*e?f<g>h|i\"j", &time), "Collection-a_b_c_d_e_f_g_h_i_j-2026-12-12T08_30_05Z");
    }

    /// Test the progress of a collection is read from velociraptor's verbose output
    #[test]
    fn test_parse_velo_line() {
        use collect::VeloEvent;
        assert_eq!(
            collect::parse_velo_line("[INFO] 2026-12-12T08:43:40Z Starting collection of Windows.Triage.Targets/SearchGlobs "),
            Some(VeloEvent::Source("SearchGlobs".to_string()))
        );
        assert_eq!(
            collect::parse_velo_line("[INFO] 2026-12-12T08:43:41Z Collected 7 rows for Windows.Triage.Targets/All_Matches_Metadata "),
            Some(VeloEvent::Matched(7))
        );
        assert_eq!(
            collect::parse_velo_line(r"[INFO] 2026-12-12T08:43:41Z Collecting file C:\Users\bob\NTUSER.DAT into /uploads/auto/C%3A/Users/bob/NTUSER.DAT (3 bytes) "),
            Some(VeloEvent::Upload { path: r"C:\Users\bob\NTUSER.DAT".to_string(), bytes: 3 })
        );
        assert_eq!(
            collect::parse_velo_line(r"[INFO] 2026-12-12T08:43:41Z Collecting file C:\Program Files\a (1).txt into /uploads/auto/C%3A/Program Files/a (1).txt (1024 bytes) "),
            Some(VeloEvent::Upload { path: r"C:\Program Files\a (1).txt".to_string(), bytes: 1024 })
        );
        assert_eq!(
            collect::parse_velo_line("[INFO] 2026-12-12T08:43:41Z Collected 7 rows for Windows.Triage.Targets/Uploads "),
            Some(VeloEvent::UploadsDone)
        );
        assert_eq!(collect::parse_velo_line("[INFO] 2026-12-12T08:43:40Z Collected 1378 rows for Windows.Triage.Targets/SearchGlobs "), None);
        assert_eq!(collect::parse_velo_line("[INFO] 2026-12-12T08:43:41Z Container hash 7e3a38"), None);
    }

    /// Test the progress counts the uploads, growing the bar if more files are uploaded than matched
    #[test]
    fn test_collect_progress() {
        use collect::VeloEvent;
        let mut progress = collect::CollectProgress::new();
        progress.update(VeloEvent::Source("SearchGlobs".to_string()));
        progress.update(VeloEvent::Matched(1));
        for bytes in [10, 20] {
            progress.update(VeloEvent::Upload { path: "C:\\x".to_string(), bytes });
        }
        progress.update(VeloEvent::UploadsDone);
        assert_eq!(progress.totals(), (2, 30));
        progress.finish();
    }

    /// make_zip builds a zip of (name, content, deflate) entries, like the zip CLI
    fn make_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        use std::io::Write;
        let mut zip = Vec::new();
        let mut central = Vec::new();
        for (name, content, deflate) in entries {
            let data = if *deflate {
                let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(content).unwrap();
                encoder.finish().unwrap()
            } else {
                content.to_vec()
            };
            let method: u16 = if *deflate { 8 } else { 0 };
            let crc = crc32fast::hash(content);
            let offset = zip.len() as u32;
            zip.extend(0x04034b50u32.to_le_bytes());
            zip.extend([20u8, 0, 0, 0]);
            zip.extend(method.to_le_bytes());
            zip.extend([0u8; 4]);
            zip.extend(crc.to_le_bytes());
            zip.extend((data.len() as u32).to_le_bytes());
            zip.extend((content.len() as u32).to_le_bytes());
            zip.extend((name.len() as u16).to_le_bytes());
            zip.extend(0u16.to_le_bytes());
            zip.extend(name.as_bytes());
            zip.extend(&data);

            central.extend(0x02014b50u32.to_le_bytes());
            central.extend([20u8, 0, 20, 0, 0, 0]);
            central.extend(method.to_le_bytes());
            central.extend([0u8; 4]);
            central.extend(crc.to_le_bytes());
            central.extend((data.len() as u32).to_le_bytes());
            central.extend((content.len() as u32).to_le_bytes());
            central.extend((name.len() as u16).to_le_bytes());
            central.extend([0u8; 12]);
            central.extend(offset.to_le_bytes());
            central.extend(name.as_bytes());
        }
        let central_offset = zip.len() as u32;
        zip.extend(&central);
        zip.extend(0x06054b50u32.to_le_bytes());
        zip.extend([0u8; 4]);
        zip.extend((entries.len() as u16).to_le_bytes());
        zip.extend((entries.len() as u16).to_le_bytes());
        zip.extend((central.len() as u32).to_le_bytes());
        zip.extend(central_offset.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip
    }

    /// Test the yaml files of a zip are extracted, both deflated and stored, into the folder only
    #[test]
    fn test_extract_zip_yaml() {
        let temp_dir = TempDir::new().unwrap();
        let artifact = b"name: Windows.Triage.Targets\nsources: []\n".repeat(50);
        let zip = make_zip(&[
            ("Windows.Triage.Targets.yaml", &artifact, true),
            ("Linux.Triage.UAC.yaml", b"name: Linux.Triage.UAC\n", false),
            ("README.md", b"not an artefact", true),
            ("../escape/Evil.yaml", b"name: Evil\n", true),
        ]);
        let extracted = collect::extract_zip_yaml(&zip, temp_dir.path()).unwrap();
        assert_eq!(extracted.len(), 3);
        assert_eq!(fs::read(temp_dir.path().join("Windows.Triage.Targets.yaml")).unwrap(), artifact);
        assert_eq!(fs::read_to_string(temp_dir.path().join("Linux.Triage.UAC.yaml")).unwrap(), "name: Linux.Triage.UAC\n");
        assert!(!temp_dir.path().join("README.md").exists());
        // the path of the entry is dropped, so nothing is written outside the folder
        assert!(temp_dir.path().join("Evil.yaml").is_file());
        assert!(!temp_dir.path().parent().unwrap().join("escape").exists());
    }

    /// Test a download that isn't a zip, i.e. a proxy's block page, or a corrupt zip is refused
    #[test]
    fn test_extract_zip_yaml_refuses_bad_downloads() {
        let temp_dir = TempDir::new().unwrap();
        let html = b"<html><body>Access to this site is blocked</body></html>";
        assert!(collect::extract_zip_yaml(html, temp_dir.path()).is_err());
        assert!(collect::extract_zip_yaml(b"", temp_dir.path()).is_err());

        let mut zip = make_zip(&[("Windows.Triage.Targets.yaml", b"name: Windows.Triage.Targets\n", false)]);
        // corrupt the stored content, so the CRC check fails
        zip[30 + "Windows.Triage.Targets.yaml".len()] ^= 0xff;
        assert!(collect::extract_zip_yaml(&zip, temp_dir.path()).is_err());
        assert!(!temp_dir.path().join("Windows.Triage.Targets.yaml").exists());

        let zip = make_zip(&[("Windows.Triage.Targets.yaml", b"name: Windows.Triage.Targets\n", false)]);
        assert!(collect::extract_zip_yaml(&zip[..zip.len() - 10], temp_dir.path()).is_err());
    }
}
