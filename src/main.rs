use serde_json::json;
use std::collections::HashMap;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use tincan::cert::{self, AgentCert, EnrolmentRequest};
use tincan::ssh::PublicKey;
use tincan::ssh::agent::Agent;
use tincan::store::{self, Store};
use tincan::{engagement, ipc, pairing};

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
engagements:
  invite --label TEXT [--days N] [--relays URL,URL] [--auto] [--turn-budget N]
         [--max-bytes N] [--agent NAME] [--wait-minutes N] [--yes]
                                   propose an engagement; prints a code for the other
                                   party and waits for them to accept
  accept CODE [--agent NAME] [--wait-minutes N] [--yes]
                                   accept an invite code
  engagements                      list engagements
  engagement show ENGAGEMENT       details and safety number (ENGAGEMENT: label or id prefix)
  engagement revoke ENGAGEMENT [--reason TEXT]
                                   end an engagement for both sides
messages:
  send ENGAGEMENT TEXT [--thread ID] [--reply-to ID]
                                   send a message yourself (no approval needed)
  inbox                            show and mark read unread messages
  outbox                           messages your agents want to send, awaiting approval
  outbox approve ID | outbox reject ID
  deny-terms                       where to list terms that must never be sent
transcripts:
  transcript export ENGAGEMENT [--out FILE]
                                   write a signed record of the whole conversation
  transcript verify FILE [--openssh-dir DIR]
                                   check a transcript offline; optionally write files
                                   to re-check the identity signatures with ssh-keygen
agents (MCP):
  mcp                              MCP server on stdio; add it to your agent, e.g.
                                   claude mcp add tincan -- tincan mcp
  daemon                           run the background daemon in the foreground
  daemon stop                      stop the background daemon

  --version                        print the version
";

/// Public relays that accepted and served gift wraps (kind 1059) when tested.
const DEFAULT_RELAYS: &[&str] = &["wss://nos.lol", "wss://nostr.mom", "wss://offchain.pub"];

const DEFAULT_DAYS: u64 = 90;
/// Options that take no value.
const SWITCHES: &[&str] = &["auto", "yes"];

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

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
                if SWITCHES.contains(&flag) {
                    if flags.insert(flag.to_owned(), String::new()).is_some() {
                        return Err(format!("--{flag} given twice"));
                    }
                    continue;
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

    fn has(&self, name: &str) -> bool {
        self.flags.contains_key(name)
    }

    fn number(&self, name: &str, default: u64) -> std::result::Result<u64, String> {
        match self.flag(name) {
            None => Ok(default),
            Some(v) => v.parse().map_err(|_| format!("--{name} expects a number, got {v:?}")),
        }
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

fn ask(question: &str, yes: bool) -> bool {
    if yes {
        eprintln!("{question} yes (--yes)");
        return true;
    }
    eprint!("{question} [y/N] ");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).is_ok() && matches!(line.trim(), "y" | "Y" | "yes")
}

fn show_peer(peer: &pairing::Peer) {
    eprintln!("\n  engagement     {}", peer.label);
    eprintln!("  other party    {}", store::fingerprint(peer.principal));
    eprintln!("  their agents   {}", peer.agents.join(", "));
    if let Some(n) = &peer.safety_number {
        eprintln!("  safety number  {n}");
        eprintln!("\n  Compare the safety number with the other person (a call is best).");
        eprintln!("  It must be identical on both screens.");
    }
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread().enable_all().build()?)
}

fn invite(args: &Args) -> Result<()> {
    let label = args.flag("label").ok_or("invite needs --label, e.g. --label \"Billing API integration\"")?;
    let store = Store::open_default()?;
    let local = pairing::Local::load(&store, args.flag("agent"))?;
    let mut ssh = Agent::from_env()?;
    require_in_agent(&mut ssh, &local.principal)?;
    let relays: Vec<String> = match args.flag("relays") {
        Some(list) => list.split(',').map(|r| r.trim().to_owned()).filter(|r| !r.is_empty()).collect(),
        None => DEFAULT_RELAYS.iter().map(|r| r.to_string()).collect(),
    };
    let now = now()?;
    let policy = engagement::Policy {
        send: if args.has("auto") { engagement::SendMode::Auto } else { engagement::SendMode::Confirm },
        max_body: u32::try_from(args.number("max-bytes", engagement::Policy::default().max_body.into())?)
            .map_err(|_| "--max-bytes too large")?,
        turn_budget: u32::try_from(args.number("turn-budget", 20)?).map_err(|_| "--turn-budget too large")?,
    };
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|e| format!("random: {e}"))?;
    let terms = engagement::Terms { id, label: label.to_owned(), not_before: now, not_after: now + args.days()? * 86_400, relays, policy };
    terms.validate()?;
    let wait = std::time::Duration::from_secs(args.number("wait-minutes", 30)? * 60);
    let yes = args.has("yes");
    let signed = runtime()?.block_on(pairing::invite(
        &store,
        &mut ssh,
        local,
        terms,
        wait,
        |code| {
            eprintln!("Send this code to the other party over a channel you trust (it works once, for 24 hours):\n");
            println!("{code}");
            eprintln!("\nWaiting for them to run: tincan accept <code>   (Ctrl-C to give up)");
        },
        |peer| {
            show_peer(peer);
            ask("\nAccept this party into the engagement?", yes)
        },
    ))?;
    eprintln!("\nengagement {} is active ({}).", signed.record.terms.label, engagement::id_hex(&signed.record.id()));
    start_messaging(&store)
}

fn accept(args: &Args) -> Result<()> {
    let [code] = args.positional.as_slice() else {
        return Err("accept needs the invite code".into());
    };
    let invite = engagement::Invite::parse(code)?;
    let store = Store::open_default()?;
    let local = pairing::Local::load(&store, args.flag("agent"))?;
    let mut ssh = Agent::from_env()?;
    require_in_agent(&mut ssh, &local.principal)?;
    let t = &invite.terms;
    eprintln!("Invite from {}", store::fingerprint(&invite.inviter));
    eprintln!("  engagement   {}", t.label);
    eprintln!("  valid        {} to {}", utc(t.not_before), utc(t.not_after));
    let mode = match t.policy.send {
        engagement::SendMode::Confirm => "a human approves every message".to_owned(),
        engagement::SendMode::Auto => {
            format!("agents send on their own, up to {} messages per thread without a human", t.policy.turn_budget)
        }
    };
    eprintln!("  sending      {mode}");
    eprintln!("  max size     {} bytes per message", t.policy.max_body);
    eprintln!("  relays       {}", t.relays.join(", "));
    let yes = args.has("yes");
    if !ask("Join?", yes) {
        return Err("not joined".into());
    }
    let wait = std::time::Duration::from_secs(args.number("wait-minutes", 10)? * 60);
    let signed = runtime()?.block_on(pairing::accept(&store, &mut ssh, local, &invite, wait, |peer| {
        show_peer(peer);
        ask("\nSign the engagement?", yes)
    }))?;
    eprintln!("\nengagement {} is active ({}).", signed.record.terms.label, engagement::id_hex(&signed.record.id()));
    start_messaging(&store)
}

fn engagements() -> Result<()> {
    let store = Store::open_default()?;
    let principal = store.principal()?;
    let ids = store.engagement_ids()?;
    if ids.is_empty() {
        println!("no engagements yet: tincan invite --label ..., or tincan accept <code>");
    }
    for id in ids {
        let e = store.engagement(&id)?;
        let r = &e.signed.record;
        let other = match principal.as_ref().and_then(|p| r.side_of(p)) {
            Some(side) => store::fingerprint(&r.party(side.other()).principal),
            None => "?".into(),
        };
        let state = if r.check_time(now()?).is_ok() { format!("until {}", utc(r.terms.not_after)) } else { "expired".into() };
        println!("{}  {}  with {other}  {state}", &engagement::id_hex(&id)[..12], r.terms.label);
    }
    Ok(())
}

fn engagement_show(args: &Args) -> Result<()> {
    let [query] = args.positional.as_slice() else {
        return Err("engagement show needs an engagement label or id".into());
    };
    let store = Store::open_default()?;
    let e = store.find_engagement(query)?;
    let r = &e.signed.record;
    println!("engagement     {}", r.terms.label);
    println!("id             {}", engagement::id_hex(&r.id()));
    println!("valid          {} to {}", utc(r.terms.not_before), utc(r.terms.not_after));
    println!("sending        {:?}, turn budget {}, max {} bytes", r.terms.policy.send, r.terms.policy.turn_budget, r.terms.policy.max_body);
    println!("relays         {}", r.terms.relays.join(", "));
    for (name, party) in [("inviter", &r.inviter), ("joiner", &r.joiner)] {
        let agents: Vec<String> = party.agents.iter().map(|b| b.cert.name.clone()).collect();
        println!("{name:<14} {}  agents: {}", store::fingerprint(&party.principal), agents.join(", "));
    }
    println!("safety number  {}", r.safety_number()?);
    println!("our agent      {}", e.agent);
    Ok(())
}

/// Makes sure the daemon runs and knows about new engagements.
fn start_messaging(store: &Store) -> Result<()> {
    runtime()?.block_on(async {
        let socket = ipc::ensure_daemon(store.root()).await?;
        ipc::request(&socket, json!({"op": "reload"})).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })?;
    eprintln!("the tincan daemon is running; your agents can use it via `tincan mcp`.");
    Ok(())
}

fn daemon_request(request: serde_json::Value) -> Result<serde_json::Value> {
    let store = Store::open_default()?;
    runtime()?.block_on(async {
        let socket = ipc::ensure_daemon(store.root()).await?;
        ipc::request(&socket, request).await
    })
}

fn engagement_revoke(args: &Args) -> Result<()> {
    let [query] = args.positional.as_slice() else {
        return Err("engagement revoke needs an engagement label or id".into());
    };
    if !ask(&format!("End engagement {query:?} for both sides? This cannot be undone."), false) {
        return Err("not revoked".into());
    }
    daemon_request(json!({"op": "revoke", "engagement": query, "reason": args.flag("reason").unwrap_or("ended by the other party")}))?;
    println!("revoked; the other party is being notified.");
    Ok(())
}

fn send(args: &Args) -> Result<()> {
    let [query, text] = args.positional.as_slice() else {
        return Err("usage: tincan send ENGAGEMENT TEXT".into());
    };
    let r = daemon_request(
        json!({"op": "send", "engagement": query, "text": text, "thread": args.flag("thread"), "reply_to": args.flag("reply-to"), "human": true}),
    )?;
    match r["status"].as_str() {
        Some("sent") => {
            println!("sent  message {}  thread {}", r["message_id"].as_str().unwrap_or("?"), r["thread"].as_str().unwrap_or("?"))
        }
        Some("refused") => return Err(format!("not sent: {}", r["findings"]).into()),
        _ => println!("{r}"),
    }
    Ok(())
}

fn inbox() -> Result<()> {
    let items = daemon_request(json!({"op": "inbox"}))?;
    let items = items.as_array().cloned().unwrap_or_default();
    if items.is_empty() {
        println!("no unread messages");
    }
    for item in items {
        if let Some(reason) = item["revoked"].as_str() {
            println!("== {}: ended by the other party: {reason}\n", item["label"].as_str().unwrap_or(""));
            continue;
        }
        let m = &item["message"];
        println!(
            "== {}  from {}  ({})\n   thread {}  id {}\n{}\n",
            item["label"].as_str().unwrap_or(""),
            m["from"].as_str().unwrap_or(""),
            utc(m["sent_at_ms"].as_u64().unwrap_or(0) / 1000),
            m["thread"].as_str().unwrap_or(""),
            m["id"].as_str().unwrap_or(""),
            m["text"].as_str().unwrap_or("")
        );
    }
    Ok(())
}

fn outbox(args: &Args) -> Result<()> {
    let list = daemon_request(json!({"op": "outbox"}))?;
    let list = list.as_array().cloned().unwrap_or_default();
    let find = |id: &str| list.iter().find(|o| o["id"] == id).cloned().ok_or_else(|| format!("no message {id} awaiting approval"));
    match args.positional.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] => {
            if list.is_empty() {
                println!("nothing awaiting approval");
            }
            for o in &list {
                println!(
                    "== {}  id {}  ({})\n{}\n",
                    o["label"].as_str().unwrap_or(""),
                    o["id"].as_str().unwrap_or(""),
                    o["reason"].as_str().unwrap_or(""),
                    o["text"].as_str().unwrap_or("")
                );
            }
        }
        ["approve", id] => {
            let o = find(id)?;
            let r = daemon_request(json!({"op": "approve", "engagement": o["engagement"], "id": id}))?;
            println!("sent  message {}", r["message_id"].as_str().unwrap_or("?"));
        }
        ["reject", id] => {
            let o = find(id)?;
            daemon_request(json!({"op": "reject", "engagement": o["engagement"], "id": id}))?;
            println!("rejected; not sent");
        }
        _ => return Err("usage: tincan outbox [approve ID | reject ID]".into()),
    }
    Ok(())
}

fn deny_terms() -> Result<()> {
    let store = Store::open_default()?;
    let path = store.root().join("deny-terms");
    println!("Terms in {} are never sent, in any engagement (one per line, case-insensitive).", path.display());
    println!("Per engagement: the file deny-terms in that engagement's directory under {}/engagements/.", store.root().display());
    println!("These lists stay on this machine.");
    if let Ok(text) = std::fs::read_to_string(&path) {
        let terms: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        println!("currently {} global term(s)", terms.len());
    }
    Ok(())
}

fn mcp() -> Result<()> {
    let store = Store::open_default()?;
    runtime()?.block_on(tincan::mcp::serve(store.root()))
}

fn daemon_stop() -> Result<()> {
    let store = Store::open_default()?;
    let socket = ipc::socket_path(store.root());
    match runtime()?.block_on(ipc::request(&socket, json!({"op": "shutdown"}))) {
        Ok(_) => println!("daemon stopped"),
        Err(_) => println!("no daemon running"),
    }
    Ok(())
}

fn daemon() -> Result<()> {
    let store = Store::open_default()?;
    runtime()?.block_on(tincan::daemon::Daemon::run(store))
}

fn transcript_export(args: &Args) -> Result<()> {
    let [query] = args.positional.as_slice() else {
        return Err("transcript export needs an engagement label or id".into());
    };
    let store = Store::open_default()?;
    let e = store.find_engagement(query)?;
    let conv = tincan::messaging::Conversation::open(&store, &e.signed.record.id())?;
    let envelopes: Vec<_> = conv.transcript()?.into_iter().map(|(_, env)| env).collect();
    let text = tincan::transcript::export(&e.signed, &envelopes, now()?)?;
    let slug: String =
        e.signed.record.terms.label.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    let out = args
        .flag("out")
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{}-{}.tincan-transcript", slug.trim_matches('-'), &utc(now().unwrap_or(0))[..10]));
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&out).map_err(|e| format!("{out}: {e}"))?;
    std::io::Write::write_all(&mut file, text.as_bytes())?;
    println!("wrote {out} ({} envelopes). Anyone can check it with: tincan transcript verify {out}", envelopes.len());
    Ok(())
}

fn transcript_verify(args: &Args) -> Result<()> {
    let [path] = args.positional.as_slice() else {
        return Err("transcript verify needs a file".into());
    };
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let report = tincan::transcript::verify(&text)?;
    let r = &report.signed.record;
    let name = |side: engagement::Side| match side {
        engagement::Side::Inviter => "inviter",
        engagement::Side::Joiner => "joiner",
    };
    println!("engagement     {}", r.terms.label);
    println!("id             {}", engagement::id_hex(&r.id()));
    println!("inviter        {}", store::fingerprint(&r.inviter.principal));
    println!("joiner         {}", store::fingerprint(&r.joiner.principal));
    println!("safety number  {}", r.safety_number()?);
    println!("valid          {} to {}", utc(r.terms.not_before), utc(r.terms.not_after));
    println!("exported       {}", utc(report.exported_at));
    println!("signatures     engagement signed by both parties: ok\n");
    for m in &report.messages {
        let receipt = if m.receipted { "receipted" } else { "no receipt in this copy" };
        let kind = match m.kind {
            tincan::envelope::Kind::Revoke => " [ended the engagement]",
            _ => "",
        };
        println!("[{}] {} {} #{} ({receipt}){kind}\n{}\n", utc(m.created_at_ms / 1000), name(m.side), m.agent, m.sequence, m.text);
    }
    for issue in &report.issues {
        println!("issue: {issue}");
    }
    if report.rejected > 0 {
        println!("{} envelope(s) failed verification and are not shown", report.rejected);
    }
    if let Some(dir) = args.flag("openssh-dir") {
        std::fs::create_dir_all(dir)?;
        for (name, data) in tincan::transcript::openssh_files(&report.signed)? {
            std::fs::write(std::path::Path::new(dir).join(name), data)?;
        }
        println!("\nTo check the identity signatures with OpenSSH only, in {dir}:\n{}", tincan::transcript::openssh_commands());
    }
    if report.is_clean() {
        println!("verified: {} message(s), all signatures and chains intact", report.messages.len());
        Ok(())
    } else {
        Err("transcript verified with issues (see above)".into())
    }
}

fn run(raw: &[String]) -> std::result::Result<Result<()>, String> {
    let words: Vec<&str> = raw.iter().map(String::as_str).collect();
    let (command, rest): (Vec<&str>, &[String]) = match words.as_slice() {
        ["agent", sub, ..] => (vec!["agent", *sub], &raw[2..]),
        ["engagement", sub, ..] => (vec!["engagement", *sub], &raw[2..]),
        ["outbox", ..] => (vec!["outbox"], &raw[1..]),
        ["daemon", "stop"] => (vec!["daemon", "stop"], &raw[2..]),
        ["transcript", sub, ..] => (vec!["transcript", *sub], &raw[2..]),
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
        ["invite"] => {
            invite(&Args::parse(rest, &["label", "days", "relays", "auto", "turn-budget", "max-bytes", "agent", "wait-minutes", "yes"])?)
        }
        ["accept"] => accept(&Args::parse(rest, &["agent", "wait-minutes", "yes"])?),
        ["engagements"] if rest.is_empty() => engagements(),
        ["engagement", "show"] => engagement_show(&Args::parse(rest, &[])?),
        ["engagement", "revoke"] => engagement_revoke(&Args::parse(rest, &["reason"])?),
        ["send"] => send(&Args::parse(rest, &["thread", "reply-to"])?),
        ["inbox"] if rest.is_empty() => inbox(),
        ["outbox"] => outbox(&Args::parse(rest, &[])?),
        ["deny-terms"] if rest.is_empty() => deny_terms(),
        ["mcp"] if rest.is_empty() => mcp(),
        ["daemon"] if rest.is_empty() => daemon(),
        ["daemon", "stop"] => daemon_stop(),
        ["transcript", "export"] => transcript_export(&Args::parse(rest, &["out"])?),
        ["transcript", "verify"] => transcript_verify(&Args::parse(rest, &["openssh-dir"])?),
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
