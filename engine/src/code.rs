//! Redacts JS comments and oversized literals before showing reusable code to other agents.
//!
//! Comments and long literals can smuggle prompt injections because approvers review the output
//! state rather than the source code. Executable tokens are preserved verbatim.

/// Strings, regexes, or identifiers longer than this are replaced with `...`.
pub const WORD_CHARS: usize = 64;
const CUT: &str = "...";

/// Keywords after which `/` always starts a regex literal rather than division.
const NOT_VALUES: [&str; 15] = [
    "return", "typeof", "case", "in", "instanceof", "new", "delete", "void", "throw", "else", "do", "extends", "break", "continue", "debugger",
];
/// Contextual keywords where `/` disambiguation requires full parsing.
const UNCLEAR: [&str; 3] = ["of", "yield", "await"];
/// Keywords whose following `(...)` is a condition rather than a value expression.
const CONDITIONS: [&str; 4] = ["if", "while", "for", "with"];

pub fn without_remarks(code: &str) -> String {
    let mut reader = Reader {
        left: code,
        shown: String::with_capacity(code.len()),
        before: Before::Operator,
        word: "",
        is_member: false,
        is_new_line: false,
        open: Vec::new(),
    };
    while reader.step() {}
    reader.shown
}

/// Tracks whether the previous token was a value, determining if `/` is division or regex start.
#[derive(Clone, Copy, PartialEq)]
enum Before {
    Value,
    Operator,
    Unclear,
}

enum Open {
    Condition,
    Paren,
    Brace,
    /// Template literal interpolation `${`.
    Template,
}

struct Reader<'a> {
    left: &'a str,
    shown: String,
    before: Before,
    word: &'a str,
    is_member: bool,
    is_new_line: bool,
    open: Vec<Open>,
}

impl<'a> Reader<'a> {
    fn step(&mut self) -> bool {
        let left = self.left;
        let Some(first) = left.chars().next() else { return false };
        if is_space(first) {
            self.is_new_line |= ends_line(first);
            self.keep(first.len_utf8());
            return true;
        }
        if left.starts_with("/*") {
            let remark = self.take(left[2..].find("*/").map_or(left.len(), |at| at + 4));
            // Block comments containing a line terminator act as a line terminator in JS.
            let has_line = remark.contains(ends_line);
            self.is_new_line |= has_line;
            self.shown.push(if has_line { '\n' } else { ' ' });
            return true;
        }
        // The sandbox does not treat HTML `<!--` / `-->` as comments; they parse as operators there.
        if left.starts_with("//") || left.starts_with("#!") {
            self.take(left.find(ends_line).unwrap_or(left.len()));
            return true;
        }
        let (word, is_member, is_new_line) = (self.word, self.is_member, self.is_new_line);
        (self.word, self.is_member, self.is_new_line) = ("", false, false);
        self.before = match first {
            '"' | '\'' => {
                self.keep(1);
                self.text(|left| left.starts_with(first));
                self.keep(1);
                Before::Value
            }
            '`' => {
                self.keep(1);
                self.template()
            }
            '/' if self.before == Before::Unclear => {
                self.shown.push_str(CUT);
                self.left = "";
                self.before
            }
            '/' if self.before == Before::Operator => {
                self.keep(1);
                let mut is_class = false;
                self.text(|left| {
                    is_class = left.starts_with('[') || is_class && !left.starts_with(']');
                    left.starts_with('/') && !is_class
                });
                self.keep(1);
                Before::Value
            }
            '(' => {
                self.open.push(if CONDITIONS.contains(&word) { Open::Condition } else { Open::Paren });
                self.operator(1)
            }
            '{' => {
                self.open.push(Open::Brace);
                self.operator(1)
            }
            ')' => {
                self.keep(1);
                if matches!(self.open.pop(), Some(Open::Condition)) { Before::Operator } else { Before::Value }
            }
            '}' => {
                self.keep(1);
                // Cannot distinguish block vs object literal without full parsing.
                if matches!(self.open.pop(), Some(Open::Template)) { self.template() } else { Before::Unclear }
            }
            ']' => {
                self.keep(1);
                Before::Value
            }
            _ if is_number(left) => {
                self.word_of(left.find(|c| !in_word(c) && c != '.').unwrap_or(left.len()));
                Before::Value
            }
            _ if in_word(first) || first == '#' => self.name(is_member),
            _ if left.starts_with("...") => self.operator(3),
            _ if left.starts_with("++") || left.starts_with("--") => {
                self.keep(2);
                if self.before == Before::Value && !is_new_line { Before::Value } else { Before::Operator }
            }
            _ => {
                self.is_member = first == '.';
                self.operator(first.len_utf8())
            }
        };
        true
    }

    fn name(&mut self, is_member: bool) -> Before {
        let left = self.left;
        let mut end = 0;
        while let Some(c) = left[end..].chars().next().filter(|c| in_word(*c) || end == 0) {
            // `\u{61}` is part of an identifier in JS.
            let escaped = left[end..].starts_with("\\u{").then(|| left[end..].find('}')).flatten();
            end += escaped.map_or(c.len_utf8(), |at| at + 1);
        }
        self.word_of(end);
        let word = &left[..end];
        if is_member {
            return Before::Value;
        }
        self.word = word;
        match word {
            _ if NOT_VALUES.contains(&word) => Before::Operator,
            _ if UNCLEAR.contains(&word) => Before::Unclear,
            _ => Before::Value,
        }
    }

    fn template(&mut self) -> Before {
        self.text(|left| left.starts_with('`') || left.starts_with("${"));
        if self.left.starts_with('$') {
            self.open.push(Open::Template);
            return self.operator(2);
        }
        self.keep(1);
        Before::Value
    }

    fn text(&mut self, mut ends: impl FnMut(&str) -> bool) {
        let mut end = 0;
        let mut is_escaped = false;
        for (at, c) in self.left.char_indices() {
            if !is_escaped && ends(&self.left[at..]) {
                break;
            }
            is_escaped = c == '\\' && !is_escaped;
            end = at + c.len_utf8();
        }
        self.word_of(end);
    }

    fn word_of(&mut self, end: usize) {
        let word = self.take(end);
        self.shown.push_str(if word.chars().count() > WORD_CHARS { CUT } else { word });
    }

    fn operator(&mut self, length: usize) -> Before {
        self.keep(length);
        Before::Operator
    }

    fn keep(&mut self, length: usize) {
        let kept = self.take(length);
        self.shown.push_str(kept);
    }

    fn take(&mut self, length: usize) -> &'a str {
        let (taken, left) = self.left.split_at(length.min(self.left.len()));
        self.left = left;
        taken
    }
}

fn ends_line(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

fn is_space(c: char) -> bool {
    c.is_whitespace() || c == '\u{feff}'
}

/// Outside strings and comments, non-whitespace non-ASCII chars can only be identifier characters.
fn in_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '\\') || !c.is_ascii() && !is_space(c)
}

fn is_number(text: &str) -> bool {
    text.trim_start_matches('.').starts_with(|c: char| c.is_ascii_digit()) && !text.starts_with("..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remarks_are_removed() {
        for (code, want) in [
            ("(s) => s // note", "(s) => s "),
            ("(s) => /* note */ s", "(s) =>   s"),
            ("(s) => {/*note\nnote*/ return 1 }", "(s) => {\n return 1 }"),
            ("#! note\n(s) => s <!--s // note", "\n(s) => s <!--s "),
            ("a // note\u{2028}b // note\rc", "a \u{2028}b \rc"),
            ("`a${/* note */ b + `${/* note */ c}//d`}/*e*/`", "`a${  b + `${  c}//d`}/*e*/`"),
            // Comments following division
            ("a / b // note", "a / b "),
            ("(a + b) / 2 /* note */ / 3 // note", "(a + b) / 2   / 3 "),
            ("x[0] / 2 // note", "x[0] / 2 "),
            ("a++ / 2 // note", "a++ / 2 "),
            ("1. / 2 // note", "1. / 2 "),
            ("this.return / 2 // note", "this.return / 2 "),
            ("a.if(x) / 2 // note", "a.if(x) / 2 "),
            ("`a` / 2 // note", "`a` / 2 "),
            // Comment-like sequences inside regex literals
            ("/[/*]/.test(a) // note", "/[/*]/.test(a) "),
            ("if (a) /\\/*/.exec(b) // note", "if (a) /\\/*/.exec(b) "),
            ("return /[\\]/*]\"/ // note", "return /[\\]/*]\"/ "),
            ("a = [/'/g, ...typeof /\"/] // note", "a = [/'/g, ...typeof /\"/] "),
            ("a\n++/[/*]/.lastIndex // note", "a\n++/[/*]/.lastIndex "),
            ("\\u{61}if (a) / 2 // note", "\\u{61}if (a) / 2 "),
            // Truncate conservatively when `/` is ambiguous
            ("{} /*/ + 1 /* note */", "{}  "),
            ("{} / 2 // note", "{} ..."),
            ("yield / 2 // note", "yield ..."),
        ] {
            assert_eq!(without_remarks(code), want, "{code}");
        }
    }

    #[test]
    fn long_words_are_cut() {
        let (fits, long) = ("é".repeat(64), "é".repeat(65));
        for (code, want) in [
            (format!("'{fits}' + `{fits}${{{fits}}}` + /{fits}/g"), format!("'{fits}' + `{fits}${{{fits}}}` + /{fits}/g")),
            (format!("'{long}' + \"{long}\\\"\""), "'...' + \"...\"".into()),
            (format!("`{long}${{1}}{long}`"), "`...${1}...`".into()),
            (format!("/{long}[/]/g.test({long}.a)"), "/.../g.test(....a)".into()),
            (format!("{{ {long}: 1, b: 2 }}"), "{ ...: 1, b: 2 }".into()),
        ] {
            assert_eq!(without_remarks(&code), want, "{code}");
        }
    }

    #[test]
    fn everything_else_stays_the_same() {
        for code in [
            "(s, p) => ({ ...s, items: [...s.items, { id: String(p.id), n: Number(p.n) / 1.5e-3 }] })",
            "(s, p) => { const r = Math.round((s.a + p.b) / 2 * 100) / 100; return { ...s, r, 't//': '/* a */', u: \"it's\", v: `${r}//` } }",
            "(s) => s.a?.b ?? s.c ? .5 : 1 / 2 / 3",
            "(s) => { for (const x of s.list) if (x < !--s.n) continue; return s.text.replace(/\\s+\\/|['\"`]/gu, '-').split('/') }",
            "(α, β) => ({ ...α, total: α.total - β.amount })",
            "",
        ] {
            assert_eq!(without_remarks(code), code);
        }
    }
}
