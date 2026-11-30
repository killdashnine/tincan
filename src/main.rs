use std::process::ExitCode;
use tincan::ssh::agent::Agent;

const USAGE: &str = "\
usage: tincan <command>

commands:
  keys        list the ssh-agent keys tincan can use as your identity
  --version   print the version
";

fn keys() -> Result<(), Box<dyn std::error::Error>> {
    let identities = Agent::from_env()?.identities()?;
    let mut usable = 0;
    for identity in identities {
        match identity.key {
            Ok(key) => {
                usable += 1;
                println!("{}  {}  {}", key.fingerprint()?, key.algorithm(), identity.comment);
            }
            Err(reason) => println!("(unusable: {reason})  {}", identity.comment),
        }
    }
    if usable == 0 {
        println!(
            "\nno usable key: tincan needs an Ed25519 key in ssh-agent. Create one with\n  \
             ssh-keygen -t ed25519        (or -t ed25519-sk for a security key)\nthen ssh-add it."
        );
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keys"] => keys(),
        ["--version" | "-V"] => {
            println!("tincan {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["--help" | "-h"] => {
            print!("{USAGE}");
            Ok(())
        }
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tincan: {e}");
            ExitCode::FAILURE
        }
    }
}
