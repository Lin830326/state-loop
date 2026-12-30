//! Object field reader shared by config and requests; missing, mistyped, or unknown fields return `E_INPUT`.

use std::ops::RangeInclusive;

use crate::error::{self, Fault};
use crate::json::{Object, Value};

pub type Result<T> = std::result::Result<T, Fault>;

pub fn invalid(message: impl Into<String>) -> Fault {
    Fault::because(error::INPUT, message)
}

#[cfg(test)]
thread_local! {
    /// Tracks which fields were read to verify published schemas do not miss any.
    pub static ASKED: std::cell::RefCell<std::collections::BTreeSet<String>> = const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}

pub struct Fields {
    place: String,
    left: Object,
}

impl Fields {
    pub fn of(value: Value, place: &str) -> Result<Fields> {
        match value {
            Value::Obj(left) => Ok(Fields { place: place.into(), left }),
            _ => Err(invalid(format!("{place} must be an object"))),
        }
    }

    pub fn has(&self, name: &str) -> bool {
        self.left.iter().any(|(key, _)| key == name)
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.left.iter().find(|(key, _)| key == name).map(|(_, value)| value)
    }

    pub fn put(&mut self, name: &str, value: Value) {
        if !self.has(name) {
            self.left.push((name.into(), value));
        }
    }

    pub fn rest(self) -> Value {
        Value::Obj(self.left)
    }

    pub fn take(&mut self, name: &str) -> Option<Value> {
        #[cfg(test)]
        ASKED.with_borrow_mut(|asked| asked.insert(format!("{}.{name}", self.place)));
        let at = self.left.iter().position(|(key, _)| key == name)?;
        Some(self.left.swap_remove(at).1)
    }

    pub fn need(&mut self, name: &str) -> Result<Value> {
        self.take(name).ok_or_else(|| self.wrong(name, "is required"))
    }

    pub fn wrong(&self, name: &str, why: &str) -> Fault {
        invalid(format!("{}.{name} {why}", self.place))
    }

    /// Reads a string with length measured in Unicode scalar values.
    pub fn text(&mut self, name: &str, length: RangeInclusive<usize>) -> Result<String> {
        let value = self.need(name)?;
        self.as_text(name, value, length)
    }

    pub fn maybe_text(&mut self, name: &str, length: RangeInclusive<usize>) -> Result<Option<String>> {
        self.take(name).map(|value| self.as_text(name, value, length)).transpose()
    }

    fn as_text(&self, name: &str, value: Value, length: RangeInclusive<usize>) -> Result<String> {
        match value {
            Value::Str(text) if length.contains(&text.chars().count()) => Ok(text),
            Value::Str(_) => Err(self.wrong(name, &format!("length must be {}..={} characters", length.start(), length.end()))),
            _ => Err(self.wrong(name, "must be a string")),
        }
    }

    pub fn int(&mut self, name: &str, range: RangeInclusive<i64>) -> Result<i64> {
        let value = self.need(name)?;
        self.as_int(name, value, range)
    }

    pub fn maybe_int(&mut self, name: &str, range: RangeInclusive<i64>) -> Result<Option<i64>> {
        self.take(name).map(|value| self.as_int(name, value, range)).transpose()
    }

    fn as_int(&self, name: &str, value: Value, range: RangeInclusive<i64>) -> Result<i64> {
        value
            .as_int()
            .filter(|n| range.contains(n))
            .ok_or_else(|| self.wrong(name, &format!("must be an integer in {}..={}", range.start(), range.end())))
    }

    pub fn flag(&mut self, name: &str, default: bool) -> Result<bool> {
        match self.take(name) {
            None => Ok(default),
            Some(Value::Bool(flag)) => Ok(flag),
            Some(_) => Err(self.wrong(name, "must be true or false")),
        }
    }

    pub fn choice<T: Copy>(&mut self, name: &str, options: &[(&str, T)]) -> Result<T> {
        let value = self.need(name)?;
        let found = options.iter().find(|(label, _)| Some(*label) == value.as_str());
        found.map(|(_, choice)| *choice).ok_or_else(|| {
            let labels: Vec<_> = options.iter().map(|(label, _)| *label).collect();
            self.wrong(name, &format!("must be one of: {}", labels.join(", ")))
        })
    }

    pub fn list(&mut self, name: &str) -> Result<Vec<Value>> {
        match self.take(name) {
            None => Ok(Vec::new()),
            Some(Value::Arr(items)) => Ok(items),
            Some(_) => Err(self.wrong(name, "must be an array")),
        }
    }

    pub fn texts(&mut self, name: &str) -> Result<Vec<String>> {
        let mut texts = Vec::new();
        for item in self.list(name)? {
            match item {
                Value::Str(text) => texts.push(text),
                _ => return Err(self.wrong(name, "must be an array of strings")),
            }
        }
        Ok(texts)
    }

    pub fn end(self) -> Result<()> {
        match self.left.first() {
            None => Ok(()),
            Some((name, _)) => {
                let name: String = name.chars().take(64).collect();
                Err(invalid(format!("{} has unrecognized field {name}", self.place)))
            }
        }
    }
}
