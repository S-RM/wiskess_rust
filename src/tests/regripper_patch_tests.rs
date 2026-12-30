#[cfg(test)]
mod tests {
    use std::fs;
    use tempfile::TempDir;
    use crate::init::setup::{patch_regripper_linux, patch_regripper_plugins, repo_dir_name};

    const UNPATCHED: &str = r#"
		while($tag) {
			if (unpack("v",substr($data,$ofs + $cnt,2)) == 0xbeef) {
				$tag = 0;
			}
		}
	while ($tag) {
		if (unpack("v",substr($data,$ofs,2)) == 0xbeef) {
			$tag = 0;
		}
	}
	while ($tag) {
		my $s = substr($data,$ofs_shortname + $cnt,1);
	}
"#;

    /// Test each unbounded scan loop is bounded by the data length, and a re-run changes nothing
    #[test]
    fn test_patch_regripper_plugins_bounds_loops() {
        let dir = TempDir::new().unwrap();
        let f = dir.path().join("shellbags.pl");
        fs::write(&f, UNPATCHED).unwrap();

        let msgs = patch_regripper_plugins(dir.path());
        assert!(msgs.iter().any(|m| m.starts_with("Patched:")));
        let out = fs::read_to_string(&f).unwrap();
        assert!(out.contains("while ($tag && $ofs + $cnt + 2 <= length($data)) {"));
        assert!(out.contains("while ($tag && $ofs + 2 <= length($data)) {"));
        assert!(out.contains("while ($tag && $ofs_shortname + $cnt < length($data)) {"));
        assert!(!out.contains("while($tag)") && !out.contains("while ($tag)"));

        let msgs = patch_regripper_plugins(dir.path());
        assert!(msgs.iter().any(|m| m.starts_with("Already patched:")));
        assert_eq!(fs::read_to_string(&f).unwrap(), out);
    }

    /// Test registry data is no longer used as a sprintf format, and a re-run changes nothing
    #[test]
    fn test_patch_regripper_plugins_fixes_formats() {
        let dir = TempDir::new().unwrap();
        let clsid = dir.path().join("clsid.pl");
        let netlogon = dir.path().join("netlogon.pl");
        fs::write(&clsid, r#"
	::rptMsg(sprintf "%-20s %-30s",::getDateFromEpoch($s->get_timestamp())."Z",$name);
	::rptMsg(sprintf "%-20s  ".$name."\\InprocServer32: ".$proc, ::getDateFromEpoch($s->get_subkey("InprocServer32")->get_timestamp())."Z");
"#).unwrap();
        fs::write(&netlogon, r#"	::rptMsg(sprintf "%-35s  $data",$name);"#).unwrap();

        let msgs = patch_regripper_plugins(dir.path());
        assert_eq!(msgs.iter().filter(|m| m.starts_with("Patched:")).count(), 2);
        assert_eq!(fs::read_to_string(&clsid).unwrap(), r#"
	::rptMsg(sprintf "%-20s %-30s",::getDateFromEpoch($s->get_timestamp())."Z",$name);
	::rptMsg(sprintf("%-20s  %s", ::getDateFromEpoch($s->get_subkey("InprocServer32")->get_timestamp())."Z", $name."\\InprocServer32: ".$proc));
"#);
        assert_eq!(fs::read_to_string(&netlogon).unwrap(), r#"	::rptMsg(sprintf("%-35s  %s",$name,$data));"#);

        let msgs = patch_regripper_plugins(dir.path());
        assert!(msgs.iter().all(|m| m.starts_with("Already patched:")));
    }

    /// Test a folder that is a link to another is patched once
    #[cfg(unix)]
    #[test]
    fn test_patch_regripper_linux_links() {
        let dir = TempDir::new().unwrap();
        let (real, link) = (dir.path().join("real"), dir.path().join("link"));
        fs::create_dir(&real).unwrap();
        fs::write(real.join("shellbags.pl"), UNPATCHED).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let msgs = patch_regripper_linux(&[&link, &real, &dir.path().join("nope")]);
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].starts_with("Patched:"));
        assert!(patch_regripper_linux(&[&dir.path().join("nope")])[0].starts_with("No regripper"));
    }

    /// Test a missing plugin directory is reported, not a panic
    #[test]
    fn test_patch_regripper_plugins_missing_dir() {
        let dir = TempDir::new().unwrap();
        let msgs = patch_regripper_plugins(&dir.path().join("nope"));
        assert!(msgs[0].starts_with("No regripper plugin directory found"));
    }

    /// Test the folder name matches what git clone makes, so setup --update pulls the right repo
    #[test]
    fn test_repo_dir_name() {
        assert_eq!(repo_dir_name("https://github.com/keydet89/RegRipper3.0.git"), "RegRipper3.0");
        assert_eq!(repo_dir_name("https://github.com/brimorlabs/KStrike"), "KStrike");
        assert_eq!(repo_dir_name("https://github.com/williballenthin/shellbags/"), "shellbags");
    }
}
