//! String constraints: linear-time `pattern` matching (no grouping/backtracking, immune to ReDoS)
//! and built-in `format` validators (date, datetime, email).

const MAX_REPEAT: usize = 1_000;
const MAX_PIECES: usize = 200;

#[derive(Clone, Debug, PartialEq)]
pub struct Pattern {
    options: Vec<Vec<Piece>>,
}

#[derive(Clone, Debug, PartialEq)]
struct Piece {
    class: Class,
    least: usize,
    most: usize,
}

#[derive(Clone, Debug, PartialEq)]
struct Class {
    ranges: Vec<(char, char)>,
    is_negated: bool,
}

impl Class {
    fn one(c: char) -> Class {
        Class { ranges: vec![(c, c)], is_negated: false }
    }

    fn has(&self, c: char) -> bool {
        self.ranges.iter().any(|(first, last)| (*first..=*last).contains(&c)) != self.is_negated
    }
}

impl Pattern {
    pub fn parse(text: &str) -> Result<Pattern, &'static str> {
        let mut rest = text.chars().peekable();
        // Matching is always anchored to the entire string, so leading `^` / trailing `$` are optional.
        rest.next_if_eq(&'^');
        let mut options = vec![Vec::new()];
        while let Some(c) = rest.next() {
            let class = match c {
                '|' => {
                    options.push(Vec::new());
                    continue;
                }
                '$' if rest.peek().is_none() => break,
                '[' => read_class(&mut rest)?,
                '\\' => Class { ranges: escaped(rest.next())?, is_negated: false },
                '.' => Class { ranges: Vec::new(), is_negated: true },
                '(' | ')' | '^' | '$' | '*' | '+' | '?' | '{' | '}' | ']' => {
                    return Err("only literals, \\d, \\w, ., [...], |, and ?, *, +, {n}, {m,n} are allowed; escape literal symbols like \\.");
                }
                c => Class::one(c),
            };
            let (least, most) = read_repeat(&mut rest)?;
            options.last_mut().expect("at least one branch").push(Piece { class, least, most });
        }
        if options.iter().map(Vec::len).sum::<usize>() > MAX_PIECES {
            return Err("pattern is too long");
        }
        Ok(Pattern { options })
    }

    pub fn matches(&self, text: &str) -> bool {
        let text: Vec<char> = text.chars().collect();
        self.options.iter().any(|pieces| matches_all(pieces, &text))
    }
}

/// Dynamic programming reachability pass over each piece without backtracking.
fn matches_all(pieces: &[Piece], text: &[char]) -> bool {
    let mut reached = vec![false; text.len() + 1];
    reached[0] = true;
    for piece in pieces {
        // Prefix sum of reachable positions before each index.
        let mut before = vec![0; reached.len() + 1];
        for (at, reached) in reached.iter().enumerate() {
            before[at + 1] = before[at] + usize::from(*reached);
        }
        let mut run = 0;
        for end in 0..reached.len() {
            if end > 0 {
                run = if piece.class.has(text[end - 1]) { run + 1 } else { 0 };
            }
            let first = end - run.min(piece.most);
            reached[end] = end.checked_sub(piece.least).is_some_and(|last| first <= last && before[last + 1] > before[first]);
        }
    }
    reached[text.len()]
}

type Rest<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn escaped(c: Option<char>) -> Result<Vec<(char, char)>, &'static str> {
    match c {
        Some('d') => Ok(vec![('0', '9')]),
        Some('w') => Ok(vec![('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')]),
        Some(c) if c.is_ascii_punctuation() || c == ' ' => Ok(vec![(c, c)]),
        _ => Err("\\ must be followed by d, w, or punctuation"),
    }
}

fn read_class(rest: &mut Rest) -> Result<Class, &'static str> {
    const UNFINISHED: &str = "unclosed [";
    let is_negated = rest.next_if_eq(&'^').is_some();
    let mut ranges = Vec::new();
    loop {
        let first = match rest.next().ok_or(UNFINISHED)? {
            ']' if ranges.is_empty() => return Err("empty character class []"),
            ']' => return Ok(Class { ranges, is_negated }),
            '[' => return Err("escape [ inside [...] as \\["),
            '\\' => match escaped(rest.next())?[..] {
                [(only, last)] if only == last => only,
                ref many => {
                    ranges.extend_from_slice(many);
                    continue;
                }
            },
            c => c,
        };
        // A trailing `-` before `]` is a literal character.
        let mut ahead = rest.clone();
        if ahead.next() != Some('-') || ahead.peek() == Some(&']') {
            ranges.push((first, first));
            continue;
        }
        rest.next();
        let last = match rest.next().ok_or(UNFINISHED)? {
            '\\' => rest.next().filter(char::is_ascii_punctuation).ok_or("range end must be a single character")?,
            c => c,
        };
        if last < first {
            return Err("reversed character range in [...]");
        }
        ranges.push((first, last));
    }
}

fn read_repeat(rest: &mut Rest) -> Result<(usize, usize), &'static str> {
    const WRONG: &str = "{...} must be {n}, {m,}, or {m,n} up to 1000";
    let (least, most) = match rest.peek() {
        Some('?') => (0, 1),
        Some('*') => (0, usize::MAX),
        Some('+') => (1, usize::MAX),
        Some('{') => {
            rest.next();
            let inside: String = std::iter::from_fn(|| rest.next_if(|c| *c != '}')).collect();
            let number = |text: &str| {
                let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
                digits.then(|| text.parse().ok()).flatten().filter(|n: &usize| *n <= MAX_REPEAT)
            };
            let (least, most) = match inside.split_once(',') {
                None => (number(&inside), number(&inside)),
                Some((least, "")) => (number(least), Some(usize::MAX)),
                Some((least, most)) => (number(least), number(most)),
            };
            // The closing `}` is consumed together with other quantifier tokens below.
            least.zip(most).filter(|(least, most)| least <= most && rest.peek().is_some()).ok_or(WRONG)?
        }
        _ => return Ok((1, 1)),
    };
    rest.next();
    match rest.peek() {
        Some('?' | '*' | '+' | '{') => Err("adjacent quantifiers are not allowed"),
        _ => Ok((least, most)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Format {
    Date,
    DateTime,
    Email,
}

impl Format {
    pub const LABELS: [(&'static str, Format); 3] = [("date", Format::Date), ("datetime", Format::DateTime), ("email", Format::Email)];

    pub fn matches(self, text: &str) -> bool {
        match self {
            Format::Date => is_date(text),
            Format::DateTime => is_datetime(text).unwrap_or(false),
            Format::Email => is_email(text),
        }
    }
}

fn digits(text: &str, count: usize) -> Option<u32> {
    (text.len() == count && text.bytes().all(|b| b.is_ascii_digit())).then(|| text.parse().ok())?
}

/// Validates a real calendar date in `YYYY-MM-DD` format.
fn is_date(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    let [year, month, day] = parts[..] else { return false };
    let (Some(year), Some(month), Some(day)) = (digits(year, 4), digits(month, 2), digits(day, 2)) else { return false };
    let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 if is_leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return false,
    };
    (1..=days).contains(&day)
}

/// Validates RFC 3339 timestamp with mandatory timezone offset (e.g. `2026-01-31T08:00:00+08:00`).
fn is_datetime(text: &str) -> Option<bool> {
    let (date, time) = text.split_once('T')?;
    let (time, zone) = time.split_at(time.find(['Z', '+', '-'])?);
    let is_clock = |hour: &str, minute: &str| digits(hour, 2).is_some_and(|n| n < 24) && digits(minute, 2).is_some_and(|n| n < 60);
    let offset = zone.strip_prefix(['+', '-']).and_then(|zone| zone.split_once(':'));
    let knows_zone = zone == "Z" || offset.is_some_and(|(hour, minute)| is_clock(hour, minute));
    let (time, fraction) = time.split_once('.').unwrap_or((time, "0"));
    let parts: Vec<&str> = time.split(':').collect();
    let [hour, minute, second] = parts[..] else { return None };
    let is_time = is_clock(hour, minute) && digits(second, 2).is_some_and(|n| n < 60);
    Some(is_date(date) && is_time && knows_zone && !fraction.is_empty() && fraction.bytes().all(|b| b.is_ascii_digit()))
}

/// Syntax-only email check: local-part, `@`, and dotted domain.
fn is_email(text: &str) -> bool {
    let Some((name, domain)) = text.split_once('@') else { return false };
    let is_label = |label: &str| {
        !label.is_empty() && !label.starts_with('-') && !label.ends_with('-') && label.chars().all(|c| c.is_alphanumeric() || c == '-')
    };
    let is_plain = |c: char| !c.is_whitespace() && !c.is_control() && !"()<>[]:;,\\\"".contains(c);
    text.chars().count() <= 254 && !name.is_empty() && name.chars().all(is_plain) && domain.contains('.') && domain.split('.').all(is_label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_whole_text_has_to_match() {
        for (pattern, good, bad) in [
            ("PO-\\d{4}-\\d{3,}", &["PO-2026-001", "PO-2026-12345"][..], &["PO-2026-01", "xPO-2026-001", "PO-2026-001 ", "", "PO-\u{ff12}\u{ff10}\u{ff12}\u{ff16}-001"][..]),
            ("^[A-Z]{3}$", &["TWD"], &["twd", "TW", "TWDX", "T-D"]),
            ("[^ \\]a-c-]+", &["xyz", "é"], &["a", "x b", "]", "-", ""]),
            ("\\w*\\.pdf|draft", &["a_1.pdf", ".pdf", "draft"], &["a.pdfx", "a-pdf", "draftdraft"]),
            ("a?a?a?aaa", &["aaa", "aaaaaa"], &["aa", "aaaaaaa"]),
            (".{2,3}", &["😀é", "abc"], &["a", "abcd"]),
            ("[\\d\\-+]{0,2}x", &["x", "1-x", "+x"], &["1-+x", "a"]),
        ] {
            let pattern = Pattern::parse(pattern).unwrap_or_else(|why| panic!("{pattern}: {why}"));
            good.iter().for_each(|text| assert!(pattern.matches(text), "{pattern:?} {text}"));
            bad.iter().for_each(|text| assert!(!pattern.matches(text), "{pattern:?} {text}"));
        }
    }

    #[test]
    fn what_is_not_understood_is_refused() {
        let long = "a".repeat(MAX_PIECES + 1);
        for bad in ["(a)", "a**", "a+?", "*a", "a{2", "a{3,2}", "a{,2}", "a{1001}", "[a", "[]", "[z-a]", "[[]", "\\s", "\\", "a$b", "a^", "a]", "[a-\\d]", &long] {
            assert!(Pattern::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn long_text_is_checked_quickly() {
        let started = std::time::Instant::now();
        let pattern = Pattern::parse("a*a*a*a*a*a*a*a*a*a*b").unwrap();
        assert!(!pattern.matches(&"a".repeat(65_536)));
        assert!(started.elapsed().as_secs() < 5);
    }

    #[test]
    fn formats() {
        for (format, good, bad) in [
            (Format::Date, &["2024-02-29", "2000-02-29", "2026-12-31"][..], &["2026-02-29", "1900-02-29", "2026-13-01", "2026-00-01", "2026-04-31", "2026-01-00", "2026-1-1", "26-01-01", "2026/01/01", "2026-01-01 ", "+026-01-01", ""][..]),
            (Format::DateTime, &["2026-01-31T08:00:00+08:00", "2026-01-31T23:59:59Z", "2026-01-31T00:00:00.123456-03:30"], &["2026-01-31", "2026-01-31T08:00:00", "2026-01-31 08:00:00Z", "2026-02-30T08:00:00Z", "2026-01-31T24:00:00Z", "2026-01-31T08:60:00Z", "2026-01-31T08:00:60Z", "2026-01-31T08:00Z", "2026-01-31T08:00:00.Z", "2026-01-31T08:00:00Z08:00", "2026-01-31T08:00:00+24:00", "2026-01-31T08:00:00+0800", "2026-01-31T08:00:00Zx"]),
            (Format::Email, &["a@b.co", "rené.x+1@mail.example.com"], &["a", "a@b", "@b.co", "a@b..co", "a@@b.co", "a b@c.co", "a@b.co\n", "a@-b.co", "<a@b.co>", "a@b.co@c.co"]),
        ] {
            good.iter().for_each(|text| assert!(format.matches(text), "{format:?} {text}"));
            bad.iter().for_each(|text| assert!(!format.matches(text), "{format:?} {text}"));
        }
    }
}
