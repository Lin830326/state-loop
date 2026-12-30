//! JSON parser and serializer. Always terminates on arbitrary input and tries to extract request `id` even on defective payloads.

use crate::error::{self, Fault};
use crate::number::Number;
use crate::sha256::{hex, sha256};

pub const MAX_DEPTH: usize = 64;

/// Preserves field order; duplicate keys are rejected during parsing.
pub type Object = Vec<(String, Value)>;

#[derive(Clone, Debug)]
pub enum Value {
    Null,
    Bool(bool),
    Num(Number),
    Str(String),
    Arr(Vec<Value>),
    Obj(Object),
}

pub fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Obj(fields_of(fields))
}

pub fn fields_of<const N: usize>(fields: [(&str, Value); N]) -> Object {
    fields.into_iter().map(|(name, value)| (name.to_string(), value)).collect()
}

impl Value {
    pub fn get(&self, name: &str) -> Option<&Value> {
        match self {
            Value::Obj(fields) => fields.iter().find(|(key, _)| key == name).map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut Value> {
        match self {
            Value::Obj(fields) => fields.iter_mut().find(|(key, _)| key == name).map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Num(number) => number.integer(),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    pub fn depth(&self) -> usize {
        match self {
            Value::Arr(items) => 1 + items.iter().map(Value::depth).max().unwrap_or(0),
            Value::Obj(fields) => 1 + fields.iter().map(|(_, value)| value.depth()).max().unwrap_or(0),
            _ => 0,
        }
    }

    /// Preserves field order and original number spelling for responses and storage.
    pub fn text(&self) -> String {
        let mut out = String::new();
        write_value(&mut out, self, false);
        out
    }

    /// RFC 8785 canonical JSON for equality, `digest`, and size limits.
    pub fn canonical(&self) -> String {
        let mut out = String::new();
        write_value(&mut out, self, true);
        out
    }

    pub fn same_as(&self, other: &Value) -> bool {
        self.canonical() == other.canonical()
    }

    pub fn fingerprint(&self) -> String {
        hex(&sha256(self.canonical().as_bytes()))
    }
}

impl From<bool> for Value {
    fn from(flag: bool) -> Self {
        Value::Bool(flag)
    }
}
impl From<i64> for Value {
    fn from(number: i64) -> Self {
        Value::Num(number.into())
    }
}
impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Value::Str(text.into())
    }
}
impl From<String> for Value {
    fn from(text: String) -> Self {
        Value::Str(text)
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map_or(Value::Null, Into::into)
    }
}
impl<T: Into<Value>> FromIterator<T> for Value {
    fn from_iter<I: IntoIterator<Item = T>>(items: I) -> Self {
        Value::Arr(items.into_iter().map(Into::into).collect())
    }
}
impl<T: Into<Value>> From<Vec<T>> for Value {
    fn from(items: Vec<T>) -> Self {
        Value::Arr(items.into_iter().map(Into::into).collect())
    }
}

fn write_value(out: &mut String, value: &Value, canonical: bool) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Num(number) if canonical => out.push_str(&number.canonical()),
        Value::Num(number) => out.push_str(number.text()),
        Value::Str(text) => write_string(out, text),
        Value::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, item, canonical);
            }
            out.push(']');
        }
        Value::Obj(fields) => {
            let mut fields: Vec<_> = fields.iter().collect();
            if canonical {
                // RFC 8785 sorts by UTF-16 code units, which differs from UTF-8 above U+FFFF.
                fields.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            }
            out.push('{');
            for (i, (name, value)) in fields.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, name);
                out.push(':');
                write_value(out, value, canonical);
            }
            out.push('}');
        }
    }
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Defect {
    Syntax,
    Encoding,
    TooDeep,
    DuplicateKey,
    LoneSurrogate,
    Number,
}

impl From<Defect> for Fault {
    fn from(defect: Defect) -> Self {
        match defect {
            Defect::Syntax => Fault::because(error::INPUT, "invalid JSON"),
            Defect::Encoding => Fault::because(error::INPUT, "invalid UTF-8"),
            Defect::TooDeep => Fault::because(error::LIMIT, format!("nesting exceeds {MAX_DEPTH} levels")),
            Defect::DuplicateKey => Fault::because(error::INPUT, "duplicate key in object"),
            Defect::LoneSurrogate => Fault::because(error::INPUT, "unpaired surrogate in string"),
            Defect::Number => {
                Fault::because(error::INPUT, "number loses precision as IEEE-754 double; use a string instead, e.g. \"9007199254740993\"")
            }
        }
    }
}

/// When `defect` is `Some`, offending subtrees are replaced with `null` so the caller can still read request `id`.
pub struct Parsed {
    pub value: Value,
    pub defect: Option<Defect>,
}

/// Returns `Err` only on syntax errors; semantic defects are recorded in `Parsed::defect`.
pub fn inspect(text: &str) -> Result<Parsed, Defect> {
    let mut parser = Parser { text, at: 0, defect: None };
    parser.blank();
    let value = parser.value(1)?;
    parser.blank();
    if parser.at < text.len() {
        return Err(Defect::Syntax);
    }
    Ok(Parsed { value, defect: parser.defect })
}

pub fn parse(text: &str) -> Result<Value, Defect> {
    let parsed = inspect(text)?;
    parsed.defect.map_or(Ok(parsed.value), Err)
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
    defect: Option<Defect>,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        self.at += usize::from(found);
        found
    }

    fn expect(&mut self, byte: u8) -> Result<(), Defect> {
        if self.eat(byte) { Ok(()) } else { Err(Defect::Syntax) }
    }

    fn blank(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn spoiled(&mut self, defect: Defect) -> Value {
        self.defect.get_or_insert(defect);
        Value::Null
    }

    fn value(&mut self, depth: usize) -> Result<Value, Defect> {
        match self.peek().ok_or(Defect::Syntax)? {
            b'{' | b'[' if depth > MAX_DEPTH => {
                self.skip_nested()?;
                Ok(self.spoiled(Defect::TooDeep))
            }
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => Ok(match self.string()? {
                Some(text) => Value::Str(text),
                None => self.spoiled(Defect::LoneSurrogate),
            }),
            b'-' | b'0'..=b'9' => self.number(),
            _ => {
                for (word, value) in [("null", Value::Null), ("true", true.into()), ("false", false.into())] {
                    if self.text[self.at..].starts_with(word) {
                        self.at += word.len();
                        return Ok(value);
                    }
                }
                Err(Defect::Syntax)
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, Defect> {
        self.expect(b'[')?;
        self.blank();
        let mut items = Vec::new();
        if self.eat(b']') {
            return Ok(Value::Arr(items));
        }
        loop {
            self.blank();
            items.push(self.value(depth + 1)?);
            self.blank();
            if self.eat(b']') {
                return Ok(Value::Arr(items));
            }
            self.expect(b',')?;
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, Defect> {
        self.expect(b'{')?;
        self.blank();
        let mut fields = Object::new();
        if self.eat(b'}') {
            return Ok(Value::Obj(fields));
        }
        loop {
            self.blank();
            let name = match self.string()? {
                Some(name) => name,
                None => {
                    self.spoiled(Defect::LoneSurrogate);
                    String::new()
                }
            };
            self.blank();
            self.expect(b':')?;
            self.blank();
            fields.push((name, self.value(depth + 1)?));
            self.blank();
            if self.eat(b'}') {
                break;
            }
            self.expect(b',')?;
        }
        self.void_duplicates(&mut fields);
        Ok(Value::Obj(fields))
    }

    /// Duplicate keys are ambiguous, so replace all duplicates with `null` and record the defect.
    fn void_duplicates(&mut self, fields: &mut Object) {
        let mut order: Vec<usize> = (0..fields.len()).collect();
        order.sort_by(|&a, &b| fields[a].0.cmp(&fields[b].0));
        for pair in order.windows(2) {
            if fields[pair[0]].0 == fields[pair[1]].0 {
                fields[pair[0]].1 = self.spoiled(Defect::DuplicateKey);
                fields[pair[1]].1 = Value::Null;
            }
        }
    }

    /// Iteratively skips overly nested containers without recursing or allocating.
    fn skip_nested(&mut self) -> Result<(), Defect> {
        let mut open = 0usize;
        loop {
            match self.peek().ok_or(Defect::Syntax)? {
                b'"' => {
                    self.string()?;
                    continue;
                }
                b'{' | b'[' => open += 1,
                b'}' | b']' => open -= 1,
                _ => {}
            }
            self.at += 1;
            if open == 0 {
                return Ok(());
            }
        }
    }

    fn number(&mut self) -> Result<Value, Defect> {
        let start = self.at;
        self.eat(b'-');
        if !self.eat(b'0') {
            self.digits()?;
        }
        if self.eat(b'.') {
            self.digits()?;
        }
        if self.eat(b'e') || self.eat(b'E') {
            let _ = self.eat(b'+') || self.eat(b'-');
            self.digits()?;
        }
        Ok(match Number::from_json(&self.text[start..self.at]) {
            Some(number) => Value::Num(number),
            None => self.spoiled(Defect::Number),
        })
    }

    fn digits(&mut self) -> Result<(), Defect> {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        if self.at > start { Ok(()) } else { Err(Defect::Syntax) }
    }

    /// Returns `None` on lone surrogates, which cannot be represented in Rust strings or RFC 8785.
    fn string(&mut self) -> Result<Option<String>, Defect> {
        self.expect(b'"')?;
        let mut out = String::new();
        let mut paired = true;
        loop {
            let start = self.at;
            while !matches!(self.peek(), None | Some(b'"' | b'\\' | 0..=0x1f)) {
                self.at += 1;
            }
            out.push_str(&self.text[start..self.at]);
            if self.eat(b'"') {
                return Ok(paired.then_some(out));
            }
            self.expect(b'\\')?;
            let escape = self.peek().ok_or(Defect::Syntax)?;
            self.at += 1;
            out.push(match escape {
                b'"' | b'\\' | b'/' => escape as char,
                b'b' => '\u{8}',
                b'f' => '\u{c}',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => match self.escaped_unit()? {
                    Some(c) => c,
                    None => {
                        paired = false;
                        continue;
                    }
                },
                _ => return Err(Defect::Syntax),
            });
        }
    }

    /// Parses a `\uXXXX` escape (and surrogate pair); returns `None` for lone surrogates.
    fn escaped_unit(&mut self) -> Result<Option<char>, Defect> {
        let first = self.hex4()?;
        if (0xd800..0xdc00).contains(&first) && self.text[self.at..].starts_with("\\u") {
            let rewind = self.at;
            self.at += 2;
            let second = self.hex4()?;
            if (0xdc00..0xe000).contains(&second) {
                return Ok(char::from_u32(0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)));
            }
            self.at = rewind;
        }
        Ok(char::from_u32(first))
    }

    fn hex4(&mut self) -> Result<u32, Defect> {
        let digits = self.text.get(self.at..self.at + 4).ok_or(Defect::Syntax)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Defect::Syntax);
        }
        self.at += 4;
        u32::from_str_radix(digits, 16).map_err(|_| Defect::Syntax)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_output_follows_rfc8785() {
        // Examples from RFC 8785 sections 3.2.2 and 3.2.3.
        let input = r#"{"numbers":[333333333.3333333,1E30,4.50,2e-3,0.000000000000000000000000001],
            "string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}"#;
        let want = r#"{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}"#;
        assert_eq!(parse(input).unwrap().canonical(), want);

        let keys = r#"{"\u20ac":1,"\r":2,"\ufb33":3,"1":4,"\ud83d\ude00":5,"\u0080":6,"\u00f6":7}"#;
        let order = parse(keys).unwrap().canonical();
        assert_eq!(order, "{\"\\r\":2,\"1\":4,\"\u{80}\":6,\"ö\":7,\"€\":1,\"😀\":5,\"\u{fb33}\":3}");
    }

    #[test]
    fn rejects_what_json_does_not_allow() {
        for bad in [
            "", "{", "[1,]", "{\"a\":1,}", "01", "1.", ".5", "+1", "-", "1e", "nul", "[1 2]", "\"\t\"", "\"\\x\"", "\"\\u12\"",
            "\"\\u+123\"", "'a'", "1 2", "\"a", "{\"a\" 1}", "{1:2}", "NaN", "\u{feff}1", "\"\\ud83d\\u12\"",
        ] {
            assert_eq!(parse(bad).unwrap_err(), Defect::Syntax, "{bad}");
        }
        assert_eq!(parse(r#"{"a":1,"\u0061":2}"#).unwrap_err(), Defect::DuplicateKey);
        assert_eq!(parse("1e999").unwrap_err(), Defect::Number);
        for lone in [r#""\ud800""#, r#""\udc00""#, r#""\ud800\ud800""#, r#""\ud800x""#, r#"{"\udfff":1}"#] {
            assert_eq!(parse(lone).unwrap_err(), Defect::LoneSurrogate, "{lone}");
        }
    }

    #[test]
    fn depth_limit_does_not_recurse() {
        let nested = |n: usize| format!("{}1{}", "[".repeat(n), "]".repeat(n));
        assert_eq!(parse(&nested(MAX_DEPTH)).unwrap().depth(), MAX_DEPTH);
        assert_eq!(parse(&nested(MAX_DEPTH + 1)).unwrap_err(), Defect::TooDeep);
        assert_eq!(parse(&nested(1_000_000)).unwrap_err(), Defect::TooDeep);
        assert_eq!(parse(&"[".repeat(1_000_000)).unwrap_err(), Defect::Syntax);
        let parsed = inspect(&format!(r#"{{"x":{},"id":"r1"}}"#, nested(100))).unwrap();
        assert_eq!(parsed.value.get("id").and_then(Value::as_str), Some("r1"));
    }

    #[test]
    fn comparison_ignores_order_and_spelling() {
        let same = |a, b| parse(a).unwrap().same_as(&parse(b).unwrap());
        assert!(same(r#"{"a":1,"b":[1.0]}"#, r#"{"b":[1e0],"a":1}"#));
        assert!(!same("1", "\"1\""));
    }
}
