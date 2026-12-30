use wiskess_rust::configs::config;
use wiskess_rust::ops::{collect, file_ops, wiskess};
use wiskess_rust::init::{scripts, setup};
use wiskess_rust::webs::web;
use wiskess_rust::whipped::whip_main;
use wiskess_rust::utils;

use std::path::PathBuf;
use std::process::exit;
use std::{path::Path,env};
use clap::{ArgAction, Parser, Subcommand};
use ctrlc;
use indicatif::MultiProgress;
use figrs::{Figlet, FigletOptions};
use console::style;
use rand::seq::SliceRandom;

/// Wiskess Help - Command line arguments
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// tool path, where binaries are stored. default gets from env var set internaly
    #[arg(short, long, default_value = "")]
    tool_path: String,
    /// Silent mode, no user input
    #[arg(short, long, action = ArgAction::SetTrue)]
    silent: bool,
    #[clap(subcommand)]
    command: Commands,
    /// Optoin to prevent making a collection from a mounted image
    #[arg(short, long, action = ArgAction::SetFalse)]
    no_collection: bool
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// setup the wiskess dependencies
    Setup {
        /// Personal github token to access public repos, if unsure how to setup see https://github.blog/2022-10-18-introducing-fine-grained-personal-access-tokens-for-github/
        #[arg(short, long, default_value = "")]
        github_token: String,
        /// Print additional info to the stdout, default is true
        #[arg(short, long, action = ArgAction::SetTrue)]
        verbose: bool,
        /// Check installation was successful
        #[arg(short, long, action = ArgAction::SetTrue)]
        check_install: bool,
        /// Update tools already installed: newer github releases, git pull of cloned repos and package upgrades
        #[arg(short, long, action = ArgAction::SetTrue)]
        update: bool,
        /// Only patch the installed RegRipper plugins, i.e. after an apt upgrade of regripper
        #[arg(short, long, action = ArgAction::SetTrue)]
        patch_regripper: bool,
    },
    /// launch the webui
    Gui {},
    /// whipped pipeline process commands
    Whipped {
        /// config file of the binaries to run as processors
        #[arg(short, long, default_value = "main.yaml")]
        config: PathBuf,
        /// config file of the artefact file paths
        #[arg(short, long, default_value = "artefacts.yaml")]
        artefacts_config: PathBuf,
        /// file path to the data source; either mounted or the root folder
        #[arg(short, long, default_value = "")]
        data_source_list: String,
        /// file path where the data is temporarily downloaded to and Wiskess output is stored locally
        #[arg(short, long)]
        local_storage: String,
        /// Start date - typically the earliest time of the incident, or a few days before
        #[arg(long)]
        start_date: String,
        /// End date - the current date or end of the incident timeframe
        #[arg(long)]
        end_date: String,
        /// IOC list file
        #[arg(short, long, default_value = "iocs.txt")]
        ioc_file: String,
        /// The link that the data is stored on, i.e https://myaccount.file.core.windows.net/myclient/?sp=rl&st=...VWjgWTY8uc%3D&sr=s
        #[arg(long)]
        in_link: String,
        /// The link where you need the wiskess output uploaded to, 
        /// i.e. https://myaccount.file.core.windows.net/results/myclient/?sp=rcwl&st=2023-04-21T20...2FZWEA%3D&sr=s
        #[arg(long)]
        out_link: String,
        /// Set this flag to update the Wiskess results, such as changing the timeframe or after adding new IOCs to the list.
        #[arg(short, long)]
        update: bool,
        /// Set this flag to keep the downloaded data on your local storage. Useful if wanting to process the data after Wiskess. 
        /// Caution: make sure you have enough disk space for all the data source list.
        #[arg(short, long)]
        keep_evidence: bool,
    },
    /// process the data with wiskess
    Wiskess {
        /// config file of the binaries to run as processors
        #[arg(short, long, default_value = "main.yaml")]
        config: PathBuf,
        /// config file of the artefact file paths
        #[arg(short, long, default_value = "artefacts.yaml")]
        artefacts_config: PathBuf,
        /// file path to the data source; either mounted or the root folder
        #[arg(short, long)]
        data_source: String,
        /// output folder that will be the destination of the processed results
        #[arg(short, long)]
        out_path: String,
        /// Start date - typically the earliest time of the incident, or a few days before
        #[arg(long)]
        start_date: String,
        /// End date - the current date or end of the incident timeframe
        #[arg(long)]
        end_date: String,
        /// IOC list file
        #[arg(short, long)]
        ioc_file: String,
        /// Skip running the Wiskess Timeline Parser (supertimeline/triage report/OpenSearch NDJSON) over the Timeline folder after wiskers/enrichers/reporters complete
        #[arg(long)]
        no_timeline_parser: bool,
        /// Known host restoration/rebuild date (ISO, e.g. 2026-05-19). 
        #[arg(long)]
        restoration_date: Option<String>,
    },
    /// take a velociraptor triage collection (zip) of a mounted drive, folder or disk image, remapped to a drive letter
    Collect {
        /// the data source: a mounted drive (i.e. E: or /mnt/windows_mount), folder, disk image (raw, dd, E01, VMDK, VHDX) or device
        #[arg(short, long)]
        data_source: String,
        /// output folder for the collection zip (Collection-<hostname>-<UTC datetime>.zip), its remapping and log
        #[arg(short, long)]
        out_path: PathBuf,
        /// drive letter the data source is collected as, i.e. the drive it was on the original host
        #[arg(long, default_value = "C:")]
        drive_letter: String,
        /// hostname recorded in the collection, default is the name of the data source
        #[arg(long, default_value = "")]
        hostname: String,
        /// comma separated velociraptor Windows.Triage.Targets targets to collect
        #[arg(long, value_delimiter = ',', default_values_t = collect::DEFAULT_TARGETS.map(String::from))]
        targets: Vec<String>,
        /// folder of velociraptor artefact definitions with Windows.Triage.Targets.yaml, default downloads them to the tools folder
        #[arg(long)]
        definitions: Option<PathBuf>,
    },
    OldWhip {
        /// config file of the binaries to run as processors
        #[arg(short, long, default_value = "main.yaml")]
        config: PathBuf,
        /// config file of the artefact file paths
        #[arg(short, long, default_value = "artefacts.yaml")]
        artefacts_config: PathBuf,
        /// file path to the data source; either mounted or the root folder
        #[arg(short, long)]
        data_source_list: String,
        /// file path where the data is temporarily downloaded to and Wiskess output is stored locally
        #[arg(short, long)]
        local_storage: String,
        /// Start date - typically the earliest time of the incident, or a few days before
        #[arg(long)]
        start_date: String,
        /// End date - the current date or end of the incident timeframe
        #[arg(long)]
        end_date: String,
        /// IOC list file
        #[arg(short, long, default_value = "iocs.txt")]
        ioc_file: String,
        /// The link that the data is stored on, i.e https://myaccount.file.core.windows.net/myclient/?sp=rl&st=...VWjgWTY8uc%3D&sr=s
        #[arg(long)]
        in_link: String,
        /// The link where you need the wiskess output uploaded to, 
        /// i.e. https://myaccount.file.core.windows.net/results/myclient/?sp=rcwl&st=2023-04-21T20...2FZWEA%3D&sr=s
        #[arg(long)]
        out_link: String,
        /// Set this flag to update the Wiskess results, such as changing the timeframe or after adding new IOCs to the list.
        #[arg(short, long)]
        update: bool,
        /// Set this flag to keep the downloaded data on your local storage. Useful if wanting to process the data after Wiskess. 
        /// Caution: make sure you have enough disk space for all the data source list.
        #[arg(short, long)]
        keep_evidence: bool,
    },
}

pub fn show_banner() {
    let font = vec!["3D-ASCII", "ANSI Shadow", "Alligator", "Banner3-D", "Big Money-ne", "DOS Rebel", "Larry 3D"];
    let font_str = font.choose(&mut rand::thread_rng()).unwrap();
    let opt = FigletOptions {
        font: font_str.to_string(), // Default font is "Standard"
        ..FigletOptions::default()
    };
    let figlet = Figlet::text("WISKESS".to_string(), opt).unwrap();
    println!("{}", style(figlet.text).magenta());
    println!("{}", style("Gavin Hull").yellow());
    const VERSION: &str = env!("CARGO_PKG_VERSION");
    let msg_version = format!("version: {}", VERSION);
    println!("{}", style(msg_version).yellow());
}



fn main() {
    // Set exit handler
    ctrlc::set_handler(move || {
        std::process::exit(0);
    }).expect("Error setting Ctrl-C handler");
 
    
    // Get the args
    let args = Args::parse();

    // Display banner
    show_banner();

    // check we are running as administrator or as root
    match utils::check_elevation() {
        std::result::Result::Ok(()) => println!("[+] Running with the right permissions"),
        Err(e) => {
            println!("[!] Please use an elevated terminal. Error: {}", e);
            exit(0)
        }
    }

    // Set tool path
    let tool_path = Path::new(&args.tool_path);
    let tool_path = match tool_path.to_str() {
        Some("") | None => {
            let path_to_exe = env::current_exe().unwrap();
            tool_path.join(&path_to_exe.parent().unwrap()).join("tools")
        }
        Some(&_) => tool_path.to_path_buf(),
    };

    // Set no_collection to true - only valid for images
    let collect = args.no_collection;

    // Set silent mode, so no prompts for user input
    let silent = args.silent;

    // TODO: check the config file exists

    match args.command {
        Commands::Setup {
            github_token,
            verbose,
            check_install,
            update,
            patch_regripper
        } => {
            if patch_regripper {
                let msgs = setup::patch_regripper(&tool_path);
                println!("{}", msgs.join("\n"));
                // fail, so an image build stops rather than shipping the unpatched plugins
                exit(msgs.iter().any(|m| !m.starts_with("Patched") && !m.starts_with("Already patched")) as i32);
            }
            if !check_install {
                // check the github_token is set, matches the regex and is accepted by the GitHub API
                let github_token = setup::ensure_valid_github_token(github_token, silent);
                // don't run setup if user only wants to check the wiskess has installed
                scripts::run_setup(&tool_path, github_token, verbose, update);
            }
            // check if setup has been run, or if any binaries are missing
            setup::check_installed(&tool_path);
        },
        Commands::Gui {  } => {
            match web::main(tool_path) {
                std::result::Result::Ok(_) => println!("GUI closed"),
                Err(e) => println!("[!] Something went wrong. Error: {e}"),
            };
        },
        Commands::Whipped { 
            config,
            artefacts_config,
            data_source_list,
            local_storage,
            start_date,
            end_date,
            ioc_file,
            in_link,
            out_link,
            update,
            keep_evidence,
        } => {            
            // Confirm date is valid
            let start_date = file_ops::check_date(start_date, &"start date".to_string());
            let end_date = file_ops::check_date(end_date, &"end date".to_string());

            let (config, artefacts_config) = utils::check_configs(config, &tool_path, artefacts_config);

            // put the args into a whipped structure
            let args = config::WhippedArgs {
                config,
                artefacts_config,
                data_source_list,
                local_storage,
                start_date,
                end_date,
                ioc_file,      
                in_link,
                out_link,
                update,
                keep_evidence,
            };

            match whip_main::whip_main(args, &tool_path) {
                std::result::Result::Ok(()) => println!("[+] Wiskess has Whipped"),
                Err(e) => println!("[!] There was an issue getting the data whipped. Error: {e}")
            }
        },
        Commands::Wiskess {
            config,
            artefacts_config,
            data_source,
            out_path,
            start_date,
            end_date,
            ioc_file,
            no_timeline_parser,
            restoration_date
        } => {
            let (config, artefacts_config) = utils::check_configs(config, &tool_path, artefacts_config);

            let args = config::MainArgs {
                out_path,
                start_date,
                end_date,
                tool_path,
                ioc_file,
                silent: args.silent,
                collect,
                out_log: PathBuf::new(),
                multi_pb: MultiProgress::new(),
                no_timeline_parser,
                restoration_date
            };
            wiskess::start_wiskess(args, &config, &artefacts_config, &data_source);
        },
        Commands::Collect {
            data_source,
            out_path,
            drive_letter,
            hostname,
            targets,
            definitions,
        } => {
            let args = collect::CollectArgs {
                data_source,
                out_path,
                drive_letter,
                hostname,
                targets,
                definitions,
                tool_path,
                silent,
            };
            match collect::run_collect(args) {
                std::result::Result::Ok(out_zip) => println!("[+] Collection saved to: {}", out_zip.display()),
                Err(e) => {
                    println!("[!] Unable to take the collection. Error: {e:#}");
                    exit(1)
                }
            }
        },
        Commands::OldWhip {
            config,
            artefacts_config,
            data_source_list,
            local_storage,
            start_date,
            end_date,
            ioc_file,      
            in_link,
            out_link,
            update,
            keep_evidence,
        } => {          
            // Confirm date is valid
            let start_date = file_ops::check_date(start_date, &"start date".to_string());
            let end_date = file_ops::check_date(end_date, &"end date".to_string());

            let (config, artefacts_config) = utils::check_configs(config, &tool_path, artefacts_config);

            // put the args into a whipped structure
            let args = config::WhippedArgs {
                config,
                artefacts_config,
                data_source_list,
                local_storage,
                start_date,
                end_date,
                ioc_file,      
                in_link,
                out_link,
                update,
                keep_evidence,
            };

            scripts::run_whipped(&tool_path, args)
        }
    }
}
