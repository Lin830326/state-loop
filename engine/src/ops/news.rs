//! Actionable notifications: summarizes the current state of changes awaiting this actor or resolved for them.

use super::{Call, Result};
use crate::json::{object, Value};
use crate::model::{Change, State, Verdict};
use crate::present::headline;
use crate::protocol::Kind;
use crate::sqlite;
use crate::store::Event;

const BATCH: i64 = 100;

pub struct News {
    pub items: Vec<Value>,
    pub seen: i64,
    pub has_more: bool,
}

pub enum Awaited {
    Waiting,
    News(Value),
    Over,
}

impl Call<'_> {
    pub fn news(&self, after: Option<i64>) -> Result<News> {
        let rules = self.on_rules();
        let mut found = Vec::new();
        // Bound both tenant and rules streams to the earliest batch cap so cursors never skip events.
        let mut end = None;
        for side in [self].into_iter().chain(&rules) {
            let events = self.store.progress(side.tenant(), after, BATCH)?;
            if after.is_some() && events.len() as i64 == BATCH {
                let last = events.last().map(|(_, event)| event.seq);
                end = end.into_iter().chain(last).min();
            }
            found.extend(events.into_iter().map(|(id, event)| (side, id, event)));
        }
        found.retain(|(_, _, event)| end.is_none_or(|end| event.seq <= end));
        found.sort_by_key(|(_, _, event)| event.seq);
        let seen = end.map_or_else(|| self.store.last_event(), Ok)?;
        let mut items = Vec::new();
        for (side, id, event) in &found {
            items.extend(side.tell(&side.peek(id)?, event)?);
        }
        Ok(News { items, seen, has_more: end.is_some() })
    }

    pub fn awaited(&self, id: &str, revisions: i64) -> Result<Awaited> {
        let change = self.peek(id)?;
        if let Some(event) = self.store.last_progress(id)? {
            if let Some(news) = self.tell(&change, &event)? {
                return Ok(Awaited::News(news));
            }
        }
        let me = Some(self.actor.name.as_str());
        let is_rewritten = change.revisions != revisions && change.editor.as_deref() == me;
        let is_over = change.state.is_final() || is_rewritten || Some(change.requester.as_str()) != me;
        Ok(if is_over { Awaited::Over } else { Awaited::Waiting })
    }

    pub fn has_lapsed(&self) -> sqlite::Result<bool> {
        let is_here = !self.store.lapsed(self.tenant(), self.now)?.is_empty();
        Ok(is_here || self.on_rules().map_or(Ok(false), |rules| rules.has_lapsed())?)
    }

    pub fn settle_lapsed(&self) -> Result<()> {
        for id in self.store.lapsed(self.tenant(), self.now)? {
            self.open(&id)?;
        }
        self.on_rules().map_or(Ok(()), |rules| rules.settle_lapsed())
    }

    fn tell(&self, change: &Change, event: &Event) -> Result<Option<Value>> {
        if !self.concerns(change, event)? {
            return Ok(None);
        }
        let shown = self.visible_change(change)?;
        let digest = shown.get("digest").and_then(Value::as_str);
        let event = self.show_event(change, event, digest)?;
        let text = headline(&shown, &event, self.now);
        Ok(Some(object([("event", event), ("change", shown), ("waitingFor", self.waiting_for(change)), ("text", text.into())])))
    }

    /// Services receive all events; humans and agents only receive items awaiting their action or resolving their requests.
    fn concerns(&self, change: &Change, event: &Event) -> Result<bool> {
        let me = &self.actor.name;
        // System expiry events are not self-authored; suppress other events triggered by the actor themselves.
        let is_own_act = event.actor == *me && !matches!(event.kind.as_str(), "expired" | "lease_expired");
        Ok(match self.actor.kind {
            Kind::Service => true,
            _ if is_own_act => false,
            Kind::Human if change.state == State::Pending => self.waiting_for_me(change),
            _ => change.requester == *me && self.is_answer(change, event)?,
        })
    }

    fn is_answer(&self, change: &Change, event: &Event) -> Result<bool> {
        Ok(match change.state {
            // Wait until all checks finish so all issues are reported together.
            State::Draft => change.waits_for_revision() && !change.has(Verdict::Pending),
            State::Pending | State::Approved | State::Executing | State::Uncertain => false,
            // Self-superseded drafts and self-initiated undos notify via the newer change instead.
            State::Voided => event.kind != "superseded",
            State::Undone => match event.data.get("by").and_then(Value::as_str) {
                Some(undo) => self.peek(undo)?.requester != self.actor.name,
                None => true,
            },
            State::Stale | State::Done | State::Rejected | State::Failed => true,
        })
    }
}
