//! `cs`: reads the arguments and environment, runs the command from `clean_slate_cs`, prints.

use std::env;
use std::path::Path;
use std::process::ExitCode;

use clean_slate_cs::doctor::{self, Status, System};
use clean_slate_cs::guest::ToolEnv;
use clean_slate_cs::sdk::{built_in_sdk, check_sdk, resolve_sdk, SDK_ENV};
use clean_slate_cs::{app, new_app, parse_args, run, Command, USAGE};

fn main() -> ExitCode {
    let mut args = Vec::new();
    for arg in env::args_os().skip(1) {
        match arg.into_string() {
            Ok(arg) => args.push(arg),
            Err(arg) => return fail(&format!("argument {arg:?} is not valid UTF-8")),
        }
    }
    let command = match parse_args(args) {
        Ok(command) => command,
        Err(err) => {
            eprintln!("error: {err}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let cwd = match env::current_dir() {
        Ok(cwd) => cwd,
        Err(err) => return fail(&format!("cannot read the current directory: {err}")),
    };
    match command {
        Command::Help => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Command::New {
            name,
            sdk,
            git,
            window,
            relative,
        } => {
            let sdk_env = env::var_os(SDK_ENV);
            match new_app(
                &name,
                sdk.as_deref(),
                sdk_env.as_deref(),
                git.as_deref(),
                window,
                relative,
                &cwd,
            ) {
                Ok(dir) => {
                    println!("created {}", dir.display());
                    println!("next: cd {name} && cs build");
                    ExitCode::SUCCESS
                }
                Err(err) => fail(&err),
            }
        }
        Command::Build { path, debug } => {
            let dir = path.unwrap_or_else(|| Path::new(".").to_path_buf());
            match app::build(&dir, !debug, &System) {
                Ok(report) => {
                    print!("{report}");
                    ExitCode::SUCCESS
                }
                Err(err) => fail(&err),
            }
        }
        Command::Run(options) => match run::run(&options, &System, &ToolEnv::from_process()) {
            Ok(code) => ExitCode::from(code),
            Err(err) => {
                eprintln!("error: cs run: {err}");
                ExitCode::from(err.exit_code())
            }
        },
        Command::Doctor { sdk } => {
            let sdk_env = env::var_os(SDK_ENV);
            let root = resolve_sdk(sdk.as_deref(), sdk_env.as_deref(), &built_in_sdk());
            let mut checks = doctor::doctor(&System, &root);
            let sdk_path = check_sdk(&root).ok();
            checks.extend(doctor::run_checks(
                &System,
                &ToolEnv::from_process(),
                sdk_path.as_deref(),
            ));
            print!("{}", doctor::render(&checks));
            if checks.iter().any(|check| check.status == Status::Missing) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
    }
}

fn fail(message: &str) -> ExitCode {
    eprintln!("error: {message}");
    ExitCode::FAILURE
}
