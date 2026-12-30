//! Selects the SQLite source. Uses the system shared library by default; when
//! `SQLITE3_SOURCE_DIR` is set, compiles `sqlite3.c` from that directory and links it statically.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

const SOURCE_DIR: &str = "SQLITE3_SOURCE_DIR";
/// Disable extension loading and double-quoted string literals.
const FLAGS: [&str; 4] = ["-O2", "-DSQLITE_THREADSAFE=1", "-DSQLITE_OMIT_LOAD_EXTENSION", "-DSQLITE_DQS=0"];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(sqlite_from_source)");
    for name in [SOURCE_DIR, "CC", "AR"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    if let Some(dir) = env::var_os(SOURCE_DIR).filter(|dir| !dir.is_empty()) {
        compile(&Path::new(&dir).join("sqlite3.c"));
        println!("cargo:rustc-cfg=sqlite_from_source");
    }
}

fn compile(source: &Path) {
    if !source.is_file() {
        fail(&format!("sqlite3.c not found in {SOURCE_DIR}: {}", source.display()));
    }
    println!("cargo:rerun-if-changed={}", source.display());
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo"));
    let (object, library) = (out.join("sqlite3.o"), out.join("libsqlite3.a"));

    let mut compiler = tool("CC", "cc");
    compiler.args(FLAGS);
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        // Support PIE executables and sub-second sleep while waiting on locks.
        compiler.args(["-fPIC", "-DHAVE_USLEEP=1"]);
    }
    run(compiler.arg("-c").arg(source).arg("-o").arg(&object), "C compiler", "CC");
    run(tool("AR", "ar").arg("rcs").arg(&library).arg(&object), "ar", "AR");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=sqlite3");
}

/// Supports flags embedded in the env var, e.g. `CC="zig cc"`.
fn tool(variable: &str, default: &str) -> Command {
    let text = env::var(variable).unwrap_or_default();
    let mut words = text.split_whitespace();
    let mut command = Command::new(words.next().unwrap_or(default));
    command.args(words);
    command
}

fn run(command: &mut Command, what: &str, variable: &str) {
    match command.status() {
        Ok(status) if status.success() => {}
        Ok(status) => fail(&format!("{what} failed ({status}): {command:?}")),
        Err(error) => fail(&format!(
            "Cannot execute {what} {:?} ({error}). Required to compile SQLite; install it or set {variable}, \
             or unset {SOURCE_DIR} to use the system SQLite.",
            command.get_program()
        )),
    }
}

fn fail(message: &str) -> ! {
    eprintln!("{message}");
    exit(1)
}
