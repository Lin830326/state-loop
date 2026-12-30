//! Decides whether a new program that repaired a reuse boundary should supersede the old reuse.
//!
//! The change completes and commits first; sample replay runs outside the transaction so slow or
//! failing replays never block the change or other processes. The swap happens in a short final
//! transaction. `Change::repairs` persists pending work so a crash resumes on next startup.

use std::collections::HashSet;
use std::thread;
use std::time::{Duration, Instant};

use super::reuse::{follows_rules, SAMPLES};
use super::rules::Rules;
use super::{Call, Program, Result};
use crate::config::Settings;
use crate::json::Value;
use crate::model::{Change, Recipe, Sample, State};
use crate::protocol::Actor;
use crate::sandbox::Sandbox;
use crate::store::{Reuse, Store};

/// Cap catch-up rounds if another process keeps completing new changes with the old reuse during replay.
const MAX_ROUNDS: usize = 3;
/// Spawning extra sandbox workers has overhead, so parallelize remaining samples only if the first is slow.
const SLOW: Duration = Duration::from_millis(100);

struct Candidate<'a> {
    settings: &'a Settings,
    change: Change,
    recipe: Recipe,
    old: Reuse,
    samples: Vec<Sample>,
}

/// Evaluate whether `change`'s code can supersede the reuses it repaired, aborting on `deadline`.
/// Stops without settling if rules change mid-flight so the next startup decides under the new rules.
pub fn try_replacement(
    rules: &Rules,
    store: &Store,
    sandbox: &Sandbox,
    tenant: &str,
    change: &str,
    deadline: Instant,
) -> Result<()> {
    let actor = Actor::engine(tenant);
    let call = Call::new(&rules.config, store, &actor, 0, None);
    let tx = store.read()?;
    let found = store.change(tenant, change)?;
    tx.commit()?;
    let mut left = found.map(|change| change.repairs).unwrap_or_default();
    while let Some(old) = left.pop() {
        call.decide_replacement(rules, sandbox, change, &old, &left, deadline)?;
    }
    Ok(())
}

impl Call<'_> {
    /// `left` holds the remaining reuse IDs still to be evaluated after `old`.
    fn decide_replacement(
        &self,
        rules: &Rules,
        sandbox: &Sandbox,
        change: &str,
        old: &str,
        left: &[String],
        deadline: Instant,
    ) -> Result<()> {
        let mut same = HashSet::new();
        for round in 1..=MAX_ROUNDS {
            let tx = self.store.read()?;
            let candidate = self.candidate(change, old)?;
            tx.commit()?;
            let Some(mut candidate) = candidate else { break };
            candidate.samples.retain(|sample| !same.contains(&sample.change));
            if !self.same_results(sandbox, &candidate.recipe, &candidate.samples, deadline) {
                break;
            }
            same.extend(candidate.samples.into_iter().map(|sample| sample.change));

            let tx = self.store.write()?;
            if !rules.are_current(self.store)? {
                return Ok(());
            }
            let mut formed = None;
            if let Some(candidate) = self.candidate(change, old)? {
                let is_new = |sample: &Sample| !same.contains(&sample.change);
                if round < MAX_ROUNDS && candidate.samples.iter().any(is_new) {
                    continue;
                }
                formed = self.replace(&candidate)?;
            }
            self.store.settle_repair(change, left, &formed)?;
            return Ok(tx.commit()?);
        }
        let tx = self.store.write()?;
        if rules.are_current(self.store)? {
            self.store.settle_repair(change, left, &None)?;
        }
        Ok(tx.commit()?)
    }

    /// Called on change completion: retain only reuses that are actually eligible for replacement.
    pub(super) fn keep_replaceable(&self, change: &mut Change) -> Result<()> {
        let mut kept = Vec::new();
        for old in std::mem::take(&mut change.repairs) {
            if self.replaceable(change, &old)?.is_some() {
                kept.push(old);
            }
        }
        change.repairs = kept;
        Ok(())
    }

    /// Eligible only when repaired via `code` with identical parameter keys and different code.
    fn replaceable(&self, change: &Change, old: &str) -> Result<Option<(&Settings, Recipe, Reuse)>> {
        let settings = self.current_policy(change).filter(|settings| settings.reuse_after > 0);
        let Some((settings, recipe)) = settings.zip(change.recipe.as_ref()) else { return Ok(None) };
        let old = self.store.reuse(self.tenant(), old)?.filter(|old| {
            old.active && old.policy == change.policy && old.param_keys == recipe.param_keys && old.code != recipe.code
        });
        Ok(old.map(|old| (settings, recipe.clone(), old)))
    }

    /// Re-verify from the store that the change is still done, the old reuse is active, and samples pass rules.
    fn candidate(&self, change: &str, old: &str) -> Result<Option<Candidate<'_>>> {
        let Some(change) = self.store.change(self.tenant(), change)?.filter(|change| change.state == State::Done) else {
            return Ok(None);
        };
        let Some((settings, recipe, old)) = self.replaceable(&change, old)? else { return Ok(None) };
        let samples = self.store.samples(self.tenant(), &old.policy, &old.id, &old.fingerprint(), SAMPLES)?;
        let candidate = Candidate { settings, change, recipe, old, samples };
        Ok(Some(candidate).filter(|candidate| follows_rules(settings, &candidate.samples)))
    }

    /// Returns the newly created reuse id, if any. Never revives a previously retired identical recipe.
    fn replace(&self, candidate: &Candidate) -> Result<Option<String>> {
        let Candidate { settings, change, recipe, old, .. } = candidate;
        let (new, formed) = match self.store.reuse_by_recipe(self.tenant(), &change.policy, &recipe.fingerprint())? {
            Some(known) if !known.active => return Ok(None),
            Some(known) => (known.id, None),
            None => {
                let new = self.form_reuse(change, recipe, settings)?;
                (new.clone(), Some(new))
            }
        };
        self.store.supersede_reuse(&old.id, &new)?;
        Ok(formed)
    }

    /// Verify the new program produces the same agent-visible output on every sample without ever seeing raw untrusted text.
    fn same_results(&self, sandbox: &Sandbox, recipe: &Recipe, samples: &[Sample], deadline: Instant) -> bool {
        let run = |sample: &Sample| {
            let program = self.rerun(recipe, sample)?;
            sandbox.run(&program, deadline).ok()
        };
        let same = |sample: &Sample, output: Option<Value>| {
            let expected = self.hidden(&sample.entity, sample.result.clone());
            output.is_some_and(|output| self.hidden(&sample.entity, output).same_as(&expected))
        };
        let Some((first, rest)) = samples.split_first() else { return true };
        let started = Instant::now();
        if !same(first, run(first)) {
            return false;
        }
        if started.elapsed() < SLOW {
            return rest.iter().all(|sample| same(sample, run(sample)));
        }
        let programs: Option<Vec<Program>> = rest.iter().map(|sample| self.rerun(recipe, sample)).collect();
        let Some(programs) = programs else { return false };
        let outputs = run_together(sandbox, &programs, deadline);
        rest.iter().zip(outputs).all(|(sample, output)| same(sample, output))
    }

    fn rerun(&self, recipe: &Recipe, sample: &Sample) -> Option<Program> {
        let none_needed = recipe.param_keys.is_empty().then(|| Value::Obj(Vec::new()));
        Some(Program {
            code: recipe.code.clone(),
            state: self.hidden(&sample.entity, sample.state.clone()),
            params: sample.params.clone().or(none_needed)?,
            is_quoted: false,
        })
    }
}

/// Run each program concurrently in its own sandbox. Failures or timeouts yield `None`.
fn run_together(sandbox: &Sandbox, programs: &[Program], deadline: Instant) -> Vec<Option<Value>> {
    thread::scope(|scope| {
        let start = |program| scope.spawn(move || sandbox.run(program, deadline).ok());
        let running: Vec<_> = programs.iter().map(start).collect();
        running.into_iter().map(|thread| thread.join().ok().flatten()).collect()
    })
}
