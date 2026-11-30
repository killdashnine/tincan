use std::collections::HashMap;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use tincan::cert::{self, AgentCert, EnrolmentRequest};
use tincan::ssh::PublicKey;
use tincan::ssh::agent::Agent;
use tincan::store::{self, Store};

const USAGE: &str = "\
usage: tincan <command>

identity:
  keys                             list the ssh-agent keys usable as your identity
  init [--key FP] [--name NAME] [--days N]
                                   make an ssh-agent key your identity and certify
                                   an agent for this host (name defaults to hostname)
agents:
  agent new --name NAME            create an agent key here; prints an enrolment request
  agent certify REQUEST [--days N] sign a request with your identity; prints a certificate
  agent install CERT               install a certificate for an agent created here
  agent list                       list this host's agents
  verify CERT                      check a certificate and show what it says

  --version                        print the version
";

const DEFAULT_DAYS: u64 = 90;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Args {
    positional: Vec<String>,
    flags: HashMap<String, String>,
}

impl Args {
    /// Splits `--flag value` pairs from positional arguments. Only `allowed`
    /// flags are accepted.
    fn parse(raw: &[String], allowed: &[&str]) -> std::result::Result<Self, String> {
        let mut positional = Vec::new();
        let mut flags = HashMap::new();
        let mut it = raw.iter();
        while let Some(arg) = it.next() {
            if let Some(flag) = arg.strip_prefix("--") {
                if !allowed.contains(&flag) {
                    return Err(format!("unknown option --{flag}"));
                }
                let value = it.next().ok_or_else(|| format!("--{flag} needs a value"))?;
                if flags.insert(flag.to_owned(), value.clone()).is_some() {
                    return Err(format!("--{flag} given twice"));
                }
            } else {
                positional.push(arg.clone());
            }
        }
        Ok(Self { positional, flags })
    }

    fn flag(&self, name: &str) -> Option<&str> {
        self.flags.get(name).map(String::as_str)
    }

    fn days(&self) -> std::result::Result<u64, String> {
        match self.flag("days") {
            None => Ok(DEFAULT_DAYS),
            Some(d) => d.parse().map_err(|_| format!("--days expects a number, got {d:?}")),
        }
    }
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// `YYYY-MM-DD HH:MM UTC` for a Unix time (proleptic Gregorian calendar).
fn utc(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

fn usable_keys(agent: &mut Agent) -> Result<Vec<(PublicKey, String)>> {
    Ok(agent.identities()?.into_iter().filter_map(|i| i.key.ok().map(|k| (k, i.comment))).collect())
}

fn pick_principal(agent: &mut Agent, wanted: Option<&str>) -> Result<PublicKey> {
    let keys = usable_keys(agent)?;
    if let Some(fp) = wanted {
        for (key, _) in &keys {
            if key.fingerprint()? == fp {
                return Ok(key.clone());
            }
        }
        return Err(format!("no Ed25519 key with fingerprint {fp} in ssh-agent (see tincan keys)").into());
    }
    match keys.as_slice() {
        [(key, _)] => Ok(key.clone()),
        [] => Err("no Ed25519 key in ssh-agent: create one with ssh-keygen -t ed25519 (or -t ed25519-sk) and ssh-add it".into()),
        _ => {
            let mut msg = String::from("several Ed25519 keys in ssh-agent; choose one with --key:");
            for (key, comment) in &keys {
                msg.push_str(&format!("\n  {}  {comment}", key.fingerprint()?));
            }
            Err(msg.into())
        }
    }
}

fn require_in_agent(agent: &mut Agent, principal: &PublicKey) -> Result<()> {
    if usable_keys(agent)?.iter().any(|(k, _)| k == principal) {
        Ok(())
    } else {
        Err(format!("your identity key {} is not loaded in ssh-agent; ssh-add it", store::fingerprint(principal)).into())
    }
}

fn hostname_agent_name() -> Result<String> {
    let raw =
        std::fs::read_to_string("/proc/sys/kernel/hostname").or_else(|_| std::fs::read_to_string("/etc/hostname")).unwrap_or_default();
    let name = raw.trim().split('.').next().unwrap_or("").to_ascii_lowercase();
    cert::validate_name(&name).map_err(|_| "cannot derive an agent name from the hostname; pass --name")?;
    Ok(name)
}

fn keys() -> Result<()> {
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

fn init(args: &Args) -> Result<()> {
    let store = Store::open_default()?;
    let mut agent = Agent::from_env()?;
    let principal = match (store.principal()?, args.flag("key")) {
        (Some(stored), None) => stored,
        (_, wanted) => pick_principal(&mut agent, wanted)?,
    };
    require_in_agent(&mut agent, &principal)?;
    store.set_principal(&principal)?;
    let name = match args.flag("name") {
        Some(name) => name.to_owned(),
        None => hostname_agent_name()?,
    };
    cert::validate_name(&name)?;
    let days = args.days()?;
    let now = now()?;

    let secret = if store.agent_names()?.contains(&name) {
        let local = store.agent(&name)?;
        if let Some(cert) = local.cert.as_ref().filter(|c| c.check_time(now).is_ok()) {
            println!("already set up: agent {name} of {}, valid until {}", store::fingerprint(&cert.principal), utc(cert.not_after));
            return Ok(());
        }
        local.secret
    } else {
        store.create_agent(&name)?
    };
    let request = EnrolmentRequest::parse(&EnrolmentRequest::create(&name, &secret)?)?;
    let text = AgentCert::issue(&request, &principal, now, days, &mut agent)?;
    let cert = AgentCert::parse(&text)?;
    store.install_cert(&text, &cert)?;
    println!("identity  {}", store::fingerprint(&principal));
    println!("agent     {name}  {}", secret.public().to_hex());
    println!("valid     until {}", utc(cert.not_after));
    Ok(())
}

fn agent_new(args: &Args) -> Result<()> {
    let name = args.flag("name").ok_or("agent new needs --name")?;
    let store = Store::open_default()?;
    let secret = store.create_agent(name)?;
    println!("{}", EnrolmentRequest::create(name, &secret)?);
    eprintln!("certify it where your identity key is: tincan agent certify <request>\nthen here: tincan agent install <certificate>");
    Ok(())
}

fn agent_certify(args: &Args) -> Result<()> {
    let [request] = args.positional.as_slice() else {
        return Err("agent certify needs exactly one enrolment request".into());
    };
    let request = EnrolmentRequest::parse(request)?;
    let store = Store::open_default()?;
    let principal = store.principal()?.ok_or("no identity on this host yet: run tincan init first")?;
    let mut agent = Agent::from_env()?;
    require_in_agent(&mut agent, &principal)?;
    let text = AgentCert::issue(&request, &principal, now()?, args.days()?, &mut agent)?;
    let cert = AgentCert::parse(&text)?;
    eprintln!("certified agent {} ({}) until {}", cert.name, cert.agent_key.to_hex(), utc(cert.not_after));
    println!("{text}");
    Ok(())
}

fn agent_install(args: &Args) -> Result<()> {
    let [text] = args.positional.as_slice() else {
        return Err("agent install needs exactly one certificate".into());
    };
    let cert = AgentCert::parse(text)?;
    cert.check_time(now()?)?;
    Store::open_default()?.install_cert(text, &cert)?;
    println!("installed: agent {} of {}, valid until {}", cert.name, store::fingerprint(&cert.principal), utc(cert.not_after));
    Ok(())
}

fn agent_list() -> Result<()> {
    let store = Store::open_default()?;
    let now = now()?;
    let names = store.agent_names()?;
    if names.is_empty() {
        println!("no agents on this host: run tincan init, or tincan agent new --name NAME");
    }
    for name in names {
        let local = store.agent(&name)?;
        let status = match &local.cert {
            None => "not certified".to_owned(),
            Some(cert) => match cert.check_time(now) {
                Ok(()) => format!("valid until {}", utc(cert.not_after)),
                Err(e) => e.to_string(),
            },
        };
        println!("{name}  {}  {status}", local.secret.public().to_hex());
    }
    Ok(())
}

fn verify(args: &Args) -> Result<()> {
    let [text] = args.positional.as_slice() else {
        return Err("verify needs exactly one certificate".into());
    };
    let cert = AgentCert::parse(text)?;
    println!("agent      {}", cert.name);
    println!("agent key  {}", cert.agent_key.to_hex());
    println!("identity   {}", store::fingerprint(&cert.principal));
    println!("valid      {} to {}", utc(cert.not_before), utc(cert.not_after));
    println!("serial     {}", cert.serial_hex());
    cert.check_time(now()?)?;
    println!("signature  ok");
    Ok(())
}

fn run(raw: &[String]) -> std::result::Result<Result<()>, String> {
    let words: Vec<&str> = raw.iter().map(String::as_str).collect();
    let (command, rest): (Vec<&str>, &[String]) = match words.as_slice() {
        ["agent", sub, ..] => (vec!["agent", *sub], &raw[2..]),
        [cmd, ..] => (vec![*cmd], &raw[1..]),
        [] => return Err(String::new()),
    };
    let result = match command.as_slice() {
        ["keys"] if rest.is_empty() => keys(),
        ["init"] => init(&Args::parse(rest, &["key", "name", "days"])?),
        ["agent", "new"] => agent_new(&Args::parse(rest, &["name"])?),
        ["agent", "certify"] => agent_certify(&Args::parse(rest, &["days"])?),
        ["agent", "install"] => agent_install(&Args::parse(rest, &[])?),
        ["agent", "list"] if rest.is_empty() => agent_list(),
        ["verify"] => verify(&Args::parse(rest, &[])?),
        ["--version" | "-V"] => {
            println!("tincan {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["--help" | "-h"] => {
            print!("{USAGE}");
            Ok(())
        }
        _ => return Err(String::new()),
    };
    Ok(result)
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    match run(&raw) {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(e)) => {
            eprintln!("tincan: {e}");
            ExitCode::FAILURE
        }
        Err(usage) => {
            if !usage.is_empty() {
                eprintln!("tincan: {usage}");
            }
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_dates() {
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(utc(1_798_761_599), "2026-12-31 23:59 UTC");
    }

    #[test]
    fn args() {
        let raw: Vec<String> = ["x", "--days", "7", "y"].iter().map(|s| s.to_string()).collect();
        let a = Args::parse(&raw, &["days"]).unwrap();
        assert_eq!(a.positional, ["x", "y"]);
        assert_eq!(a.days().unwrap(), 7);
        assert!(Args::parse(&raw, &[]).is_err());
        assert!(Args::parse(&["--days".to_string()], &["days"]).is_err());
    }
}
