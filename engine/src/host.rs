//! Host-side request dispatch when the engine acts as its own host (MCP mode, approval CLI):
//! actor identity comes from startup arguments and timestamps come from the system clock.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::engine::Engine;
use crate::error::Fault;
use crate::json::{object, Value};
use crate::ops::{Awaited, News, Review};
use crate::protocol::{envelope, read_actor, Actor};
use crate::store::new_id;

pub struct Who {
    pub actor: Actor,
    told: Value,
}

impl Who {
    pub fn new(kind: &str, id: &str, tenant: &str) -> Result<Who, Fault> {
        let told = object([("kind", kind.into()), ("id", id.into()), ("tenant", tenant.into())]);
        Ok(Who { actor: read_actor(told.clone())?, told })
    }

    /// Comma-separated roles assigned to this actor by the host launcher.
    pub fn with_roles(self, roles: Option<&str>) -> Result<Who, Fault> {
        let (Some(roles), Value::Obj(mut told)) = (roles, self.told.clone()) else { return Ok(self) };
        told.push(("roles".into(), roles.split(',').map(str::trim).collect()));
        let told = Value::Obj(told);
        Ok(Who { actor: read_actor(told.clone())?, told })
    }

    /// Marks this actor as physically present at the terminal hosting the ledger.
    /// Only set after verifying interactive terminal presence.
    pub fn at_terminal(mut self) -> Who {
        self.actor.at_terminal = true;
        self
    }

    pub fn run(&self, engine: &Engine, op: &str, input: Value) -> Result<Value, Fault> {
        let request =
            object([("v", 1.into()), ("id", new_id("host")?.into()), ("op", op.into()), ("input", input)]);
        let mut request = envelope(object([("actor", self.told.clone()), ("now", now()?.into()), ("req", request)]))?;
        request.actor.at_terminal = self.actor.at_terminal;
        engine.run(&request)
    }

    pub fn review(&self, engine: &Engine, change: &str) -> Result<Review, Fault> {
        engine.review(&self.actor, now()?, change)
    }

    /// Reason why approval is currently blocked; see `Call::refusal_of`.
    pub fn refusal(&self, engine: &Engine, change: &str) -> Result<Option<Fault>, Fault> {
        engine.refusal(&self.actor, now()?, change)
    }

    pub fn news(&self, engine: &Engine, after: Option<i64>) -> Result<News, Fault> {
        engine.news(&self.actor, now()?, after)
    }

    /// Sequence number of the latest event; anything after this is considered new.
    pub fn latest(&self, engine: &Engine) -> Result<i64, Fault> {
        self.news(engine, Some(i64::MAX)).map(|news| news.seen)
    }

    pub fn awaited(&self, engine: &Engine, change: &str, revisions: i64) -> Result<Awaited, Fault> {
        engine.awaited(&self.actor, now()?, change, revisions)
    }
}

pub fn now() -> Result<i64, Fault> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(Fault::internal)?;
    i64::try_from(now.as_millis()).map_err(Fault::internal)
}
