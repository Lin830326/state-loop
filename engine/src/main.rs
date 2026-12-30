//! State-Loop core engine: NDJSON request/response over stdio, plus `mcp`, `approve`, `watch`, `hook`, `export`, and `rules` modes.

mod approve;
mod chat;
mod code;
mod config;
mod diff;
mod engine;
mod error;
mod export;
mod fields;
#[rustfmt::skip]
#[allow(clippy::all)]
mod gates;
mod host;
mod json;
mod lock;
mod mcp;
mod model;
mod number;
mod ops;
mod os;
mod path;
mod pattern;
mod policy;
mod present;
mod protocol;
mod rulebook;
mod rules;
mod sandbox;
mod sha256;
mod sqlite;
mod stages;
mod store;
mod watch;

use std::io::{self, BufRead, IsTerminal, Write};
use std::process::ExitCode;

use error::Fault;

const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

const USAGE: &str = "\
Usage:
  state-loop-engine --db <sqlite-file> --config <config-file>
  state-loop-engine mcp --db <sqlite-file> --config <config-file> --agent <agent-id> --tenant <tenant> [--approver <human-id> [--roles <role,role>]]
  state-loop-engine approve --db <sqlite-file> --config <config-file> --approver <human-id> --tenant <tenant> [--roles <role,role>]
  state-loop-engine watch --db <sqlite-file> --config <config-file> --as <agent|human|service>:<id> --tenant <tenant> [--roles <role,role>] [--after <seq>]
  state-loop-engine hook --db <sqlite-file> --config <config-file> --agent <agent-id> --tenant <tenant>
  state-loop-engine export --db <sqlite-file> --tenant <tenant> [--after <seq>] [--config <config-file>]
  state-loop-engine rules --db <sqlite-file> [--config <config-file>]
  state-loop-engine rules apply --db <sqlite-file> --config <config-file> --as <agent|human|service>:<id> [--note <note>]
  state-loop-engine rules recover --db <sqlite-file> --config <config-file> --as human:<id>";

/// Exit code that tells agent hosts to surface stderr output back to the agent.
const WAKES_THE_AGENT: u8 = 2;

fn main() -> ExitCode {
    // Print only source location on panic so payload values are never leaked to stderr.
    std::panic::set_hook(Box::new(|info| {
        eprintln!("internal panic: {}", info.location().map(ToString::to_string).unwrap_or_default());
    }));
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == [sandbox::WORKER_FLAG] {
        return sandbox::worker::main();
    }
    match start(&args) {
        Ok(code) => code,
        Err(problem) => {
            eprintln!("{problem}");
            ExitCode::FAILURE
        }
    }
}

fn start(args: &[String]) -> Result<ExitCode, String> {
    let served = match args {
        [mode, args @ ..] if mode == "mcp" => {
            let needed = ["--db", "--config", "--agent", "--tenant"];
            let ([db, config, agent, tenant], [approver, roles]) = options(args, needed, ["--approver", "--roles"]).ok_or(USAGE)?;
            if roles.is_some() && approver.is_none() {
                return Err("--roles specifies approver roles and requires --approver".into());
            }
            let agent = host::Who::new("agent", agent, tenant).map_err(|fault| fault.message)?;
            let approver = approver.map(|id| host::Who::new("human", id, tenant)?.with_roles(roles)).transpose();
            let approver = approver.map_err(|fault| fault.message)?;
            let mut server = mcp::Server::new(open(db, config)?, agent, approver).map_err(|fault| fault.message)?;
            serve(|line| match line {
                Line::Whole(line) => server.answer(&line),
                Line::TooLong => Some(mcp::Server::too_long(MAX_LINE_BYTES)),
            })
        }
        [mode, args @ ..] if mode == "approve" => {
            let ([db, config, approver, tenant], [roles]) =
                options(args, ["--db", "--config", "--approver", "--tenant"], ["--roles"]).ok_or(USAGE)?;
            if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
                return Err("approve must be run interactively by a human in a terminal, not by a script or agent".into());
            }
            let approver = host::Who::new("human", approver, tenant).and_then(|who| who.with_roles(roles));
            let approver = approver.map_err(|fault| fault.message)?.at_terminal();
            let engine = open(db, config)?;
            approve::Session::new(&engine, &approver, approve::typed(io::stdin()), io::stdout().lock()).run()
        }
        [mode, args @ ..] if mode == "watch" => {
            let ([db, config, who, tenant], [roles, after]) =
                options(args, ["--db", "--config", "--as", "--tenant"], ["--roles", "--after"]).ok_or(USAGE)?;
            let (kind, id) = who.split_once(':').ok_or(USAGE)?;
            let who = host::Who::new(kind, id, tenant).and_then(|who| who.with_roles(roles)).map_err(|fault| fault.message)?;
            let after = after.map(|after| after.parse().ok().filter(|seq| *seq >= 0).ok_or("--after must be a non-negative event seq")).transpose()?;
            let engine = open(db, config)?;
            let (sender, closed) = std::sync::mpsc::channel();
            watch::when_closed(sender);
            return watch::watch(&engine, &who, after, &closed, &mut io::stdout().lock()).map(|()| ExitCode::SUCCESS);
        }
        [mode, args @ ..] if mode == "hook" => {
            let ([db, config, agent, tenant], []) =
                options(args, ["--db", "--config", "--agent", "--tenant"], []).ok_or(USAGE)?;
            let agent = host::Who::new("agent", agent, tenant).map_err(|fault| fault.message)?;
            // stderr is forwarded to the agent, so suppress config drift notices.
            let news = watch::hook(&open_quietly(db, config)?, &agent, &mut io::stdin().lock())?;
            let Some(news) = news else { return Ok(ExitCode::SUCCESS) };
            eprintln!("{news}");
            return Ok(ExitCode::from(WAKES_THE_AGENT));
        }
        [mode, args @ ..] if mode == "export" => {
            let ([db, tenant], [after, config]) =
                options(args, ["--db", "--tenant"], ["--after", "--config"]).ok_or(USAGE)?;
            let after = after
                .map(|after| after.parse().ok().filter(|seq| *seq >= 0).ok_or("--after must be a non-negative event seq"))
                .transpose()?
                .unwrap_or(0);
            let config = config.map(read_config).transpose()?;
            export::write_stdout(db, tenant, after, config.as_ref())?;
            return Ok(ExitCode::SUCCESS);
        }
        [mode, args @ ..] if mode == "rules" => return rules(args).map(|()| ExitCode::SUCCESS),
        args => {
            let ([db, config], []) = options(args, ["--db", "--config"], []).ok_or(USAGE)?;
            let engine = open(db, config)?;
            serve(|line| match line {
                Line::Whole(line) => Some(engine.answer(&line)),
                Line::TooLong => {
                    let fault = Fault::because(error::LIMIT, format!("line exceeds {MAX_LINE_BYTES} bytes"));
                    Some(protocol::reply(None, Err(fault)))
                }
            })
        }
    };
    served.map(|()| ExitCode::SUCCESS).map_err(|e| format!("stdio I/O error: {e}"))
}

fn rules(args: &[String]) -> Result<(), String> {
    let submitter = |who: &str| {
        let (kind, id) = who.split_once(':').ok_or(USAGE)?;
        // Rules are tenant-less; use a placeholder tenant only to validate actor syntax.
        let who = host::Who::new(kind, id, "rules").map_err(|fault| fault.message)?;
        Ok::<_, String>(who)
    };
    match args {
        [verb, args @ ..] if verb == "apply" => {
            let ([db, config, who], [note]) = options(args, ["--db", "--config", "--as"], ["--note"]).ok_or(USAGE)?;
            let actor = ops::rules::on_their_side(&submitter(who)?.actor);
            rulebook::print(&rulebook::apply(db, read_config(config)?, &actor, note.unwrap_or_default())?)
        }
        [verb, args @ ..] if verb == "recover" => {
            let ([db, config, who], []) = options(args, ["--db", "--config", "--as"], []).ok_or(USAGE)?;
            if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
                return Err("rules recover must be run interactively in a terminal on the ledger host".into());
            }
            let actor = ops::rules::on_their_side(&submitter(who)?.at_terminal().actor);
            rulebook::recover(db, &read_config(config)?, &actor, &approve::typed(io::stdin()), io::stdout().lock())
        }
        args => {
            let ([db], [config]) = options(args, ["--db"], ["--config"]).ok_or(USAGE)?;
            rulebook::print(&rulebook::show(db, config.map(read_config))?)
        }
    }
}

fn options<'a, const N: usize, const M: usize>(args: &'a [String], needed: [&str; N], extra: [&str; M]) -> Option<([&'a str; N], [Option<&'a str>; M])> {
    let mut found = [None; N];
    let mut more = [None; M];
    for pair in args.chunks(2) {
        let [name, value] = pair else { return None };
        let slot = match needed.iter().position(|known| known == name) {
            Some(at) => &mut found[at],
            None => &mut more[extra.iter().position(|known| known == name)?],
        };
        if slot.replace(value.as_str()).is_some() {
            return None;
        }
    }
    found.iter().all(Option::is_some).then(|| (found.map(Option::unwrap_or_default), more))
}

fn read_config(config: &str) -> Result<config::Config, String> {
    let text = std::fs::read_to_string(config).map_err(|e| format!("cannot read config file {config}: {e}"))?;
    config::Config::parse(&text).map_err(|fault| format!("invalid config: {}", fault.message))
}

fn open(db: &str, config: &str) -> Result<engine::Engine, String> {
    let engine = open_quietly(db, config)?;
    engine.notice.iter().for_each(|notice| eprintln!("{notice}"));
    Ok(engine)
}

fn open_quietly(db: &str, config: &str) -> Result<engine::Engine, String> {
    engine::Engine::start(db, read_config(config)).map_err(|fault| match fault.code {
        code if code == error::INPUT => fault.message,
        code if code == error::INTERNAL => format!("cannot open ledger {db}: invalid file, bad path, or permission denied (see previous line)"),
        _ => format!("cannot open ledger {db}: {}", fault.message),
    })
}

fn serve(mut answer: impl FnMut(Line) -> Option<String>) -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    while let Some(line) = read_line(&mut input)? {
        let Some(mut reply) = answer(line) else { continue };
        reply.push('\n');
        output.write_all(reply.as_bytes())?;
        output.flush()?;
    }
    Ok(())
}

enum Line {
    Whole(Vec<u8>),
    TooLong,
}

/// Reads until `\n` or EOF, draining oversized lines without buffering them in memory.
fn read_line(input: &mut impl BufRead) -> io::Result<Option<Line>> {
    let mut line = Vec::new();
    let mut length = 0;
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            return Ok((length > 0).then(|| finish_line(line, length)));
        }
        let end = chunk.iter().position(|byte| *byte == b'\n');
        let part = &chunk[..end.unwrap_or(chunk.len())];
        length += part.len();
        if length <= MAX_LINE_BYTES {
            line.extend_from_slice(part);
        }
        let used = part.len() + usize::from(end.is_some());
        input.consume(used);
        if end.is_some() {
            return Ok(Some(finish_line(line, length)));
        }
    }
}

fn finish_line(line: Vec<u8>, length: usize) -> Line {
    if length <= MAX_LINE_BYTES { Line::Whole(line) } else { Line::TooLong }
}
