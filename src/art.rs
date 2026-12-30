pub mod paths {
    use std::{env, fs, path::{Component, Path, PathBuf}, collections::HashMap};
    use glob::{glob_with, MatchOptions, Pattern};
    use inquire::Text;
    use regex::Regex;
    use rayon::prelude::*;
    use crate::{configs::config::{self, Artefacts}, ops::{get_files, file_ops::{self, log_msg}}};

    pub fn check_art(artefacts: Vec<Artefacts>, data_source: &String, silent: bool, main_args: &config::MainArgs) -> HashMap<String, String> {
        let mut art_paths = HashMap::new();
        // TODO: Loop through all artefact paths and check if file/folder exists, if not check alt and legacy path
        for art in artefacts {
            let art_name = format!("{}", art.name);
            let path_str = &art.path.replace(
                "{root}", 
                data_source
            );
            // resolve the path_str into a path, and add it to art_path hash
            get_path(path_str, &mut art_paths, &art_name);
            if art_paths.get(&art.name).is_none() {
                // TODO: check urlencoded filename
                get_enc_path(path_str, &mut art_paths, &art_name);
                if art.legacy != "" {
                    // check legacy path
                    let path_str_leg = &art.legacy.replace(
                        "{root}", 
                        data_source
                    );
                    get_path(&path_str_leg, &mut art_paths, &art_name);
                }
                if art_paths.get(&art.name).is_none() && art.name != "none" {
                    file_ops::log_msg(&main_args.out_log, format!("[-] Path for {} not found at {}", art.name, path_str));
                    if silent {
                        // path not found, set as empty to skip processing
                        art_paths.insert(
                            art.name,
                            "wiskess_none".to_string()
                        );
                    } else {
                        // ask the user for the path
                        get_users_path(&art_name, &mut art_paths);
                    }
                } else if art.name == "none" {
                    // if art name has been given none in the config, ignore and add
                    art_paths.insert(
                        art.name,
                        art.path.to_string()
                    );
                }
            }
        }
        // Return a hashmap of artefact paths
        art_paths
    }

    /// Natively collect PowerShell PSReadLine ConsoleHost_history.txt files from each
    /// user's profile into `{out_path}/PSReadLine/<username>_ConsoleHost_history.txt`.
    ///
    /// This is the native-Rust equivalent of the Windows `consolehost_history` pwsh
    /// wisker, so the history is collected on Linux (and Windows) without PowerShell.
    /// Globbing is case-insensitive so it works regardless of NTFS path casing.
    pub fn collect_consolehost(data_paths: &HashMap<String, String>, main_args: &config::MainArgs) {
        // The glob pattern is resolved by check_art, with {root} already substituted.
        let pattern = match data_paths.get("consolehost_history") {
            Some(p) if p != "wiskess_none" => p.clone(),
            _ => return,
        };

        let dest_dir = Path::new(&main_args.out_path).join("PSReadLine");
        let mut made_dir = false;
        for entry in glob_any_case(&pattern) {
            if !entry.is_file() {
                continue;
            }
            let user = extract_user(&entry).unwrap_or_else(|| "unknown".to_string());
            if !made_dir {
                file_ops::make_folders(&dest_dir);
                made_dir = true;
            }
            let dest = dest_dir.join(format!("{user}_ConsoleHost_history.txt"));
            match fs::copy(&entry, &dest) {
                Ok(_) => file_ops::log_msg(
                    &main_args.out_log,
                    format!("[+] Collected consolehost history: {} -> {}", entry.display(), dest.display()),
                ),
                Err(e) => file_ops::log_msg(
                    &main_args.out_log,
                    format!("[!] Unable to collect consolehost history {}: {}", entry.display(), e),
                ),
            }
        }
    }

    /// Extract the username from a path that contains a `Users/<name>/...` segment,
    /// matched case-insensitively. Works for names containing spaces
    /// (e.g. `Users/Gavin Hull/...`), since each path component is taken whole.
    fn extract_user(path: &Path) -> Option<String> {
        let comps: Vec<String> = path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect();
        let idx = comps.iter().position(|c| c.eq_ignore_ascii_case("Users"))?;
        comps.get(idx + 1).cloned()
    }

    fn get_enc_path(path_str: &String, art_paths: &mut HashMap<String, String>, art_name: &String) {
        let path = Path::new(path_str);
        let filename = path.file_name();
        if filename != None {
            let parent = path.parent().unwrap();
            let filename_str = filename.unwrap().to_str().unwrap().replace(":","%3A");
            let enc_path = format!(
                "{}/{}", 
                parent.to_str().unwrap(), 
                filename_str);
            // get the path that has url encoding
            get_path(&enc_path, art_paths, art_name);
        }
    }

    /// check the mounted drive artefact is readable, and if not copy to the 
    /// "out_path/Artefacts" folder. This works on windows-only, as linux has no
    /// issue with permissions of mounted artefacts. It will check if the base
    /// path is a drive letter, and return early if not, as that's typically a collection.
    /// 
    /// Return: the updated datapaths with any copied files and the original paths
    /// 
    /// Args:
    /// * `data_paths` - a hash of the artefact name and filepath of it {name:'pagefile',path:'c:/pagefile.sys'}
    /// * `main_args` - a vector of the main args from main.rs, including the output path
    pub fn check_copy_art(data_paths: HashMap<String, String>, main_args: &config::MainArgs) -> HashMap<String, String> {
        let mut data_paths_clone = match check_collection(&data_paths) {
            Ok(value) => value,
            Err(value) => return value,
        };
        
        if env::consts::OS == "windows" && main_args.collect {
            // set the path where artefacts are copied to
            let dest_path = Path::new(&main_args.out_path).join("Artefacts");
            file_ops::make_folders(&dest_path);
            let dest_path_str = dest_path.clone().into_os_string().into_string().unwrap();
            
            // Collect items that need processing
            let items_to_process: Vec<(String, String)> = data_paths
                .iter()
                .filter(|(_, path)| !check_art_access(path, &main_args.out_log))
                .map(|(name, path)| (name.clone(), path.clone()))
                .collect();
            
            // Pre-create all necessary directories sequentially
            for (_, path) in &items_to_process {
                let base_path = format!("{}\\", &data_paths["base"]);
                let filename = &path.replace(&base_path, "");
                let dest_dir = Path::new(&dest_path_str).join(filename);
                let path_path = Path::new(path);
                
                if path_path.is_file() {
                    file_ops::make_folders(dest_dir.parent().unwrap());
                } else {
                    file_ops::make_folders(Path::new(&dest_dir.into_os_string()));
                }
            }
            
            // Process items in parallel and collect results with log messages
            let results: Vec<(String, String, String)> = items_to_process
                .par_iter()
                .map(|(name, path)| {
                    // set the string for the filesystem, i.e. `\\\\.\\d:`
                    let filesystem = format!("\\\\.\\{}", &data_paths["base"].replace("\\",""));
                    // set the base_path to remove the root drive, i.e. `d:\\` from the filename, i.e. `d:\\pagefile.sys`
                    let base_path = format!("{}\\", &data_paths["base"]);
                    let filename = &path.replace(&base_path, "");
                    let path_path = Path::new(path);
                    
                    let (new_path, log_message) = match get_files::get_file(&filesystem, &filename, &dest_path_str, path_path.is_file()) {
                        Ok(_) => {
                            let msg = format!("[+] Copy done for file: {path}");
                            let new_path = Path::new(&dest_path).join(filename.replace(":", "_")).to_str().unwrap().to_string();
                            (new_path, msg)
                        }   
                        Err(e) => {
                            // check if the file has already been copied from the datasource
                            let (msg, new_path) = if Regex::new(r"^Tried to open .+ for writing$")
                                .unwrap()
                                .is_match(e.to_string().as_str()) {
                                let msg = format!("[ ] Already copied file: {path}. Error: {}\n", e);
                                let new_path = Path::new(&dest_path).join(filename.replace(":", "_")).to_str().unwrap().to_string();
                                (msg, new_path)
                            } else {
                                let msg = format!("[!] Unable to copy file: {path}. Error: {}\n", e);
                                let new_path = path.to_owned();
                                (msg, new_path)
                            };
                            (new_path, msg)
                        }
                    };
                    
                    (name.clone(), new_path, log_message)
                })
                .collect();
            
            // Process results sequentially 
            for (name, new_path, log_message) in results {
                log_msg(&main_args.out_log, log_message);
                data_paths_clone.insert(name, new_path);
            }
        }
        data_paths_clone    
    }

    /// check if the collection has a base path that is the root
    /// serves as a good way to check if the data source is a collection or a mounted drive
    /// 
    /// Args:
    /// * `data_paths` - hash of the paths in form: pagefile: C:\pagefile.sys
    /// 
    /// returns the datapaths as Ok if a mounted drive, otherwise as Err if a collection
    pub fn check_collection(data_paths: &HashMap<String, String>) -> Result<HashMap<String, String>, HashMap<String, String>> {
        let data_paths_clone = data_paths.to_owned();
        let base_path = Path::new(&data_paths_clone["base"]);
        match base_path.parent() {
            Some(_) => {
                return Err(data_paths_clone);
            },
            None => (),
        };
        Ok(data_paths_clone)
    }
    
    fn check_art_access(filepath: &String, out_log: &Path) -> bool {
        match file_ops::check_access(&filepath) {
            Ok(_message) => {
                // println!("{message}");
                true
            }
            Err(e) => {
                log_msg(out_log, format!("[!] Unable to read file: {filepath}, please copy it. Error: {}", e));
                false
            }
        }
    }

    /// Ask the user to type the file path of an artefact, this checks if the path
    /// exists. If it doesn't exist it trusts the user's input anyway.
    /// 
    /// Args:
    /// * art_name - the name of the artefact, i.e. pagefile
    /// * art_paths - the file path to the artefact, i.e. c:/pagefile.sys
    fn get_users_path(art_name: &String, art_paths: &mut HashMap<String, String>) {
        let msg = format!("What is the file path of {}?", &art_name);
        let path_ask = Text::new(&msg).prompt();
        match path_ask {
            Ok(path_ask) => {
                get_path(&path_ask, art_paths, &art_name);
                if art_paths.get(art_name).is_none() {
                    // user's path not found, adding to hash anyway
                    art_paths.insert(
                        art_name.to_string(),
                        path_ask
                    );
                }
            },
            Err(inquire::InquireError::OperationCanceled) => (),
            Err(_) => println!("An error occured when asking you for the path."),
        }
    }

    fn get_path(path_str: &String, art_paths: &mut HashMap<String, String>, art_name: &String) {
        let path_arg = Path::new(path_str);
        if path_arg.exists() {
            // add path to hash
            art_paths.insert(
                art_name.to_string(),
                path_arg.display().to_string()
            );
        } else {
            // On Linux paths are case-sensitive; try a case-insensitive lookup
            // by listing the parent directory and matching on lowercased names
            if let Some(resolved) = find_case_insensitive(path_arg) {
                art_paths.insert(
                    art_name.to_string(),
                    resolved.display().to_string()
                );
            } else if let Some(found) = glob_any_case(path_str).first() {
                // add path to hash
                art_paths.insert(
                    art_name.to_string(),
                    wildcard_real_case(path_str, found)
                );
            }
        }
    }

    /// Resolve a path case-insensitively, one component at a time, so a
    /// mismatch anywhere in the path is found (i.e. `System32/SRU` vs `System32/sru`).
    /// Components that exist as written are used directly; otherwise the
    /// directory is listed and matched on lowercased names.
    pub fn find_case_insensitive(path: &Path) -> Option<std::path::PathBuf> {
        let mut resolved = std::path::PathBuf::new();
        for comp in path.components() {
            let exact = resolved.join(comp);
            if exact.exists() || !matches!(comp, std::path::Component::Normal(_)) {
                resolved = exact;
                continue;
            }
            let target = comp.as_os_str().to_string_lossy().to_lowercase();
            let dir = if resolved.as_os_str().is_empty() { Path::new(".") } else { resolved.as_path() };
            resolved = std::fs::read_dir(dir).ok()?.flatten().find_map(|entry| {
                if entry.file_name().to_string_lossy().to_lowercase() == target {
                    Some(entry.path())
                } else {
                    None
                }
            })?;
        }
        Some(resolved)
    }

    fn is_wildcard(part: &str) -> bool {
        part.contains(['*', '?'])
    }

    /// Every path matching a wildcard path, whatever the case of its names. glob's own
    /// case-insensitive option only covers the parts with a wildcard: a plain name is looked
    /// up as written, so on Linux `Users/*/PSReadline` misses a folder called PSReadLine.
    pub fn glob_any_case(path_str: &str) -> Vec<PathBuf> {
        let parts: Vec<Component> = Path::new(path_str).components().collect();
        let Some(first) = parts.iter().position(|c| is_wildcard(&c.as_os_str().to_string_lossy())) else {
            return vec![];
        };
        // the folders before the first wildcard are names, even if they hold a [ or ]
        let Some(base) = find_case_insensitive(&parts[..first].iter().collect::<PathBuf>()) else {
            return vec![];
        };
        let mut pattern = PathBuf::from(Pattern::escape(&base.to_string_lossy()));
        for part in &parts[first..] {
            let part = part.as_os_str().to_string_lossy();
            // [P]SReadLine is a pattern, so glob lists the folder and compares without case
            pattern.push(match part.chars().next() {
                Some(c) if c.is_alphabetic() && !is_wildcard(&part) => format!("[{c}]{}", &part[c.len_utf8()..]),
                _ => part.to_string(),
            });
        }
        let opts = MatchOptions { case_sensitive: false, ..Default::default() };
        match glob_with(&pattern.to_string_lossy(), opts) {
            // Don't bail on the first Err
            Ok(entries) => entries.filter_map(|e| e.map_err(|e| println!("{e:?}")).ok()).collect(),
            Err(e) => {
                println!("{e:?}");
                vec![]
            }
        }
    }

    /// The wildcard path with its plain names spelt as they are on disk, since the tools given
    /// the path match its case.
    fn wildcard_real_case(path_str: &str, found: &Path) -> String {
        let parts: Vec<Component> = Path::new(path_str).components().collect();
        let real: Vec<Component> = found.components().collect();
        // ** can match any number of folders, so the names don't line up
        if parts.len() != real.len() {
            return path_str.to_string();
        }
        let path: PathBuf = parts.iter().zip(&real)
            .map(|(p, r)| if is_wildcard(&p.as_os_str().to_string_lossy()) { p } else { r })
            .collect();
        let end = path_str.chars().last().filter(|c| std::path::is_separator(*c));
        format!("{}{}", path.display(), end.map(String::from).unwrap_or_default())
    }
}
