//! Exact decimal arithmetic. Compares amounts without floating-point drift and rejects numbers that change under IEEE-754 double conversion.

use std::cmp::Ordering;

/// Reject exponents with more than this many digits to avoid position overflow.
const MAX_EXPONENT_DIGITS: usize = 15;
/// ECMAScript switches to exponential notation above 21 integer digits.
const PLAIN_DIGITS: i64 = 21;

/// Value is `0.d1d2d3... * 10^point`. `digits` has no leading/trailing zeros; zero has empty `digits`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decimal {
    negative: bool,
    digits: String,
    point: i64,
}

impl Decimal {
    pub const ZERO: Decimal = Decimal { negative: false, digits: String::new(), point: 0 };

    /// Parses a plain decimal string (e.g. "-100000.10"). Disallows leading `+`, whitespace, exponents, or omitted digits.
    pub fn from_plain(text: &str) -> Option<Decimal> {
        let unsigned = text.strip_prefix('-').unwrap_or(text);
        let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, "0"));
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        (digits(whole) && digits(fraction)).then(|| Decimal::build(text.starts_with('-'), whole, fraction, 0))
    }

    /// Expects `text` to already conform to JSON number grammar.
    fn from_json(text: &str) -> Option<Decimal> {
        let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
        let size = exponent.trim_start_matches(['+', '-']).trim_start_matches('0');
        if size.len() > MAX_EXPONENT_DIGITS {
            return None;
        }
        let exponent = size.parse().unwrap_or(0) * if exponent.starts_with('-') { -1 } else { 1 };
        let unsigned = mantissa.trim_start_matches('-');
        let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
        Some(Decimal::build(mantissa.starts_with('-'), whole, fraction, exponent))
    }

    fn build(negative: bool, whole: &str, fraction: &str, exponent: i64) -> Decimal {
        let all = format!("{whole}{fraction}");
        let significant = all.trim_start_matches('0');
        let leading = (all.len() - significant.len()) as i64;
        let digits = significant.trim_end_matches('0').to_string();
        if digits.is_empty() {
            return Decimal { negative: false, digits, point: 0 };
        }
        Decimal { negative, digits, point: whole.len() as i64 - leading + exponent }
    }

    /// Returns true when `|self - other| <= limit`.
    pub fn is_within(&self, limit: &Decimal, other: &Decimal) -> bool {
        let exceeds = |a, b| sign_of_sum([(a, 1), (b, -1), (limit, -1)]) == Ordering::Greater;
        !exceeds(self, other) && !exceeds(other, self)
    }

    pub fn is_integer(&self) -> bool {
        self.point >= self.digits.len() as i64
    }

    /// Returns true when the exact sum of `values` does not exceed `limit`.
    pub fn add_up_within(values: &[Decimal], limit: &Decimal) -> bool {
        let terms = || values.iter().map(|value| (value, 1)).chain([(limit, -1)]).filter(|(value, _)| !value.digits.is_empty());
        let lowest = terms().map(|(value, _)| value.point - value.digits.len() as i64).min().unwrap_or(0);
        let highest = terms().map(|(value, _)| value.point).max().unwrap_or(0);
        let mut columns = vec![0; (highest - lowest) as usize];
        for (value, sign) in terms() {
            let sign = if value.negative { -sign } else { sign };
            for (column, digit) in columns[(value.point - lowest) as usize - value.digits.len()..].iter_mut().zip(value.digits.bytes().rev()) {
                *column += sign * i64::from(digit - b'0');
            }
        }
        let (mut carry, mut is_zero) = (0i64, true);
        for column in columns {
            is_zero &= (column + carry).rem_euclid(10) == 0;
            carry = (column + carry).div_euclid(10);
        }
        carry < 0 || (carry == 0 && is_zero)
    }

    /// ECMAScript `Number::toString` representation.
    fn format(&self) -> String {
        let (digits, count, point) = (self.digits.as_str(), self.digits.len() as i64, self.point);
        let zeros = |n: i64| "0".repeat(n as usize);
        let body = if count == 0 {
            "0".into()
        } else if count <= point && point <= PLAIN_DIGITS {
            format!("{digits}{}", zeros(point - count))
        } else if 0 < point && point <= PLAIN_DIGITS {
            format!("{}.{}", &digits[..point as usize], &digits[point as usize..])
        } else if -6 < point && point <= 0 {
            format!("0.{}{digits}", zeros(-point))
        } else {
            let dot = if count > 1 { "." } else { "" };
            format!("{}{dot}{}e{:+}", &digits[..1], &digits[1..], point - 1)
        };
        if self.negative { format!("-{body}") } else { body }
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let sign = |d: &Decimal| if d.digits.is_empty() { 0 } else if d.negative { -1 } else { 1 };
        sign(self).cmp(&sign(other)).then_with(|| {
            let size = self.point.cmp(&other.point).then_with(|| self.digits.cmp(&other.digits));
            if self.negative { size.reverse() } else { size }
        })
    }
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compares the signed sum of three decimals against zero.
///
/// Sums from the most significant digit downward and stops once lower digits cannot flip the sign,
/// skipping zero gaps so extreme scales like `1e300` and `1e-999999` never expand.
fn sign_of_sum(terms: [(&Decimal, i64); 3]) -> Ordering {
    let digit = |d: &Decimal, place: i64| {
        let at = usize::try_from(d.point - place).ok();
        let digit = at.and_then(|at| d.digits.as_bytes().get(at)).map_or(0, |byte| i64::from(byte - b'0'));
        if d.negative { -digit } else { digit }
    };
    let (mut sum, mut place) = (0, i64::MAX);
    loop {
        let left = terms.iter().filter(|(d, _)| d.point - (d.digits.len() as i64) < place - 1);
        let next = left.map(|(d, _)| d.point.min(place - 1)).max();
        let Some(next) = next.filter(|next| sum == 0 || *next == place - 1) else { return sum.cmp(&0) };
        place = next;
        sum = sum * 10 + terms.iter().map(|(d, sign)| sign * digit(d, place)).sum::<i64>();
        // Remaining tail of each of the 3 terms is strictly < 1 at this place, so their sum is < 3.
        if sum.abs() >= 3 {
            return sum.cmp(&0);
        }
    }
}

/// A JSON number preserving its original spelling while guaranteeing lossless IEEE-754 double round-trip.
#[derive(Clone, Debug)]
pub struct Number(String);

/// Spellings longer than this are normalized to avoid storing redundant zeros.
const MAX_KEPT_CHARS: usize = 40;
/// Significant digits and exponent range always preserved losslessly by f64.
const SAFE_DIGITS: usize = 15;
const SAFE_POINTS: std::ops::RangeInclusive<i64> = -290..=300;

impl Number {
    /// Expects `text` to conform to JSON number grammar. Returns `None` if f64 round-trip changes the value,
    /// preventing silent corruption through JS transforms.
    pub fn from_json(text: &str) -> Option<Number> {
        let exact = Decimal::from_json(text)?;
        let safe = exact.digits.len() <= SAFE_DIGITS && SAFE_POINTS.contains(&exact.point);
        if !safe && shortest(text.parse().ok()?)? != exact {
            return None;
        }
        Some(Number(if text.len() <= MAX_KEPT_CHARS { text.into() } else { exact.format() }))
    }

    pub fn text(&self) -> &str {
        &self.0
    }

    pub fn decimal(&self) -> Decimal {
        Decimal::from_json(&self.0).expect("validated on construction")
    }

    /// RFC 8785 canonical spelling (construction already verified exact shortest f64 representation).
    pub fn canonical(&self) -> String {
        self.decimal().format()
    }

    /// IEEE-754 safe integer (`|n| < 2^53`).
    pub fn integer(&self) -> Option<i64> {
        self.canonical().parse().ok().filter(|n: &i64| n.unsigned_abs() < 1 << 53)
    }
}

/// Shortest decimal representation that parses back to the same f64 (matching ECMAScript).
fn shortest(double: f64) -> Option<Decimal> {
    if !double.is_finite() {
        return None;
    }
    let shortest = format!("{double:e}");
    let mantissa = shortest.split('e').next().unwrap_or_default();
    let digits = mantissa.bytes().filter(u8::is_ascii_digit).count();
    // Tie-break to even when two equally short spellings are equidistant; `{:e}` does not guarantee this.
    let even = format!("{double:.*e}", digits - 1);
    Decimal::from_json(if even.parse() == Ok(double) { &even } else { &shortest })
}

impl From<i64> for Number {
    fn from(n: i64) -> Self {
        Number(n.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8785_numbers() {
        for (input, want) in [
            ("0", "0"), ("-0", "0"), ("-0.0", "0"), ("1.0", "1"), ("10", "10"), ("1e3", "1000"), ("4.50", "4.5"),
            ("2e-3", "0.002"), ("0.000001", "0.000001"), ("0.0000001", "1e-7"), ("1E30", "1e+30"),
            ("333333333.3333333", "333333333.3333333"), ("0.000000000000000000000000001", "1e-27"),
            ("5e-324", "5e-324"), ("1.7976931348623157e308", "1.7976931348623157e+308"),
            ("295147905179352830000", "295147905179352830000"), ("1e21", "1e+21"),
            ("999999999999999900000", "999999999999999900000"), ("-1.5e-9", "-1.5e-9"),
        ] {
            assert_eq!(Number::from_json(input).unwrap().canonical(), want, "{input}");
        }
    }

    #[test]
    fn numbers_that_a_double_would_change_are_refused() {
        for text in ["0.1", "9007199254740994", "-9007199254740992", "123456789012345", "1e300", "2.9802322387695312e-8"] {
            assert!(Number::from_json(text).is_some(), "{text}");
        }
        for text in [
            "9007199254740993", "0.12345678901234567891", "0.10000000000000000001", "1e400", "-1e400", "1e-400", "4e-324",
            "1e-99999999999999999999", "1.7976931348623159e308", "333333333.33333329",
            // Exact f64 value, but prints as a shorter distinct decimal.
            "2.98023223876953125e-8", "295147905179352825856",
        ] {
            assert!(Number::from_json(text).is_none(), "{text}");
        }
    }

    #[test]
    fn the_original_text_is_kept() {
        for text in ["1.50", "10000000000000000000000000", "1e30", "-0"] {
            assert_eq!(Number::from_json(text).unwrap().text(), text);
        }
        let long = format!("1.{}", "0".repeat(1000));
        assert_eq!(Number::from_json(&long).unwrap().text(), "1");
        assert_eq!(Number::from_json("1e3").unwrap().integer(), Some(1000));
        assert_eq!(Number::from_json("9007199254740992").unwrap().integer(), None);
    }

    #[test]
    fn differences_compare_exactly() {
        let number = |s: &str| Decimal::from_json(s).unwrap();
        for (a, b, limit, want) in [
            ("100", "600", "500", true), ("100", "600.01", "500", false), ("600.01", "100", "500", false),
            ("-250", "250", "500", true), ("-250", "250.0000000000000000000001", "500", false),
            ("0.1", "0.3", "0.2", true), ("5", "5", "0", true), ("0", "0", "0", true), ("5", "5.1", "0", false),
            ("1e300", "1e300", "0", true), ("1e300", "1e-300", "1e300", true), ("1e300", "-1e-300", "1e300", false),
            ("1e-999999999999", "0", "1e-999999999999", true), ("1e-999999999999", "0", "0", false),
            ("1000", "999", "1", true), ("1000", "998.9", "1", false), ("99999", "0.5", "99998.5", true),
            ("123456789012345678901234567890", "123456789012345678901234567891", "1", true),
            ("123456789012345678901234567890", "123456789012345678901234567891.1", "1", false),
        ] {
            let (a, b, limit) = (number(a), number(b), number(limit));
            assert_eq!((a.is_within(&limit, &b), b.is_within(&limit, &a)), (want, want), "{a:?} {b:?} {limit:?}");
        }
        for a in -30i64..30 {
            for b in -30..30 {
                for limit in 0..40 {
                    let [x, y, z] = [a, b, limit].map(|n| Decimal::build(n < 0, &n.abs().to_string(), "", -1));
                    assert_eq!(x.is_within(&z, &y), (a - b).abs() <= limit, "{a} {b} {limit}");
                }
            }
        }
    }

    #[test]
    fn sums_are_exact() {
        let numbers = |list: &[&str]| list.iter().map(|text| Decimal::from_json(text).unwrap()).collect::<Vec<_>>();
        for (values, limit, want) in [
            (&["0.1", "0.2"][..], "0.3", true), (&["0.1", "0.2"], "0.29999999999999999999", false), (&[], "0", true), (&[], "-0.01", false),
            (&["1e300", "1e-300"], "1e300", false), (&["1e300", "-1e-300"], "1e300", true), (&["1e300", "-1e300"], "0", true),
            (&["99999", "1"], "100000", true), (&["99999", "1.0000001"], "100000", false), (&["-5", "-6"], "-11", true), (&["-5", "-5.9"], "-11", false),
            (&["0", "0.0"], "0", true),
        ] {
            assert_eq!(Decimal::add_up_within(&numbers(values), &numbers(&[limit])[0]), want, "{values:?} {limit}");
        }
        for a in -25i64..25 {
            for b in -25..25 {
                for limit in -30..30 {
                    let [x, y, z] = [a, b, limit].map(|n| Decimal::build(n < 0, &n.abs().to_string(), "", -1));
                    assert_eq!(Decimal::add_up_within(&[x, y], &z), a + b <= limit, "{a} {b} {limit}");
                }
            }
        }
        let whole = ["0", "7", "-10", "1.0", "1e3", "12e-1", "0.5", "1e-3"].map(|text| Decimal::from_json(text).unwrap().is_integer());
        assert_eq!(whole, [true, true, true, true, true, false, false, false]);
    }

    #[test]
    fn decimals_compare_exactly() {
        let plain = |s| Decimal::from_plain(s).unwrap();
        let ordered = ["-10.01", "-10", "-0.5", "0", "0.09", "0.1", "0.10000000000000000001", "9.99", "10", "100000.10", "100000.11"];
        for pair in ordered.windows(2) {
            assert!(plain(pair[0]) < plain(pair[1]), "{pair:?}");
        }
        assert_eq!(plain("007.500"), plain("7.5"));
        assert_eq!(plain("-0.00"), plain("0"));
        assert_eq!(Number::from_json("1.0001e5").unwrap().decimal(), plain("100010"));
        for bad in ["", "-", "+1", " 1", "1 ", "1.", ".5", "1e3", "0x1", "\u{ff11}", "1,000", "NaN", "--1", "1.2.3"] {
            assert!(Decimal::from_plain(bad).is_none(), "{bad}");
        }
    }
}
