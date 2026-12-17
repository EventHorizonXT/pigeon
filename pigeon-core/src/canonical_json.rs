//! Deterministic canonical JSON serialization matching `canonicalJson` in `src/lib/bundle.ts`.
//!
//! Exact ECMAScript / RFC 8785 (JCS) parity:
//! - Object keys sorted by **UTF-16 code unit order** (`a.encode_utf16().cmp(b.encode_utf16())`),
//!   matching JS `a < b ? -1 : 1` across the entire Unicode range (including supplementary planes
//!   `U+10000..=U+10FFFF` vs BMP `U+E000..=U+FFFF`).
//! - All finite JSON numbers are converted to IEEE-754 binary64 (`as_f64()`) and formatted with
//!   exact ECMAScript `Number::toString` (ECMA-262 §6.1.6.1.20 / RFC 8785 §3.2.2.3) rules:
//!   `-0.0` normalizes to `0`, fixed decimal for `10^-6 <= |x| < 10^21`, scientific notation with
//!   explicit `e+` / `e-` outside that range, and exact binary64 rounding for integers beyond
//!   `Number.MAX_SAFE_INTEGER`.
//! - `canonical_json_value` rejects non-finite numbers if ever constructed; generic
//!   `canonical_json<T>` delegates to `serde_json::to_value` first, which maps Rust `f64::NAN` /
//!   `f64::INFINITY` to JSON `null` (matching JS `JSON.stringify`).
//! - Standard JSON string escaping (matching `JSON.stringify` for all valid UTF-8 strings).

use std::cmp::Ordering;

use serde::Serialize;

use crate::CoreError;

/// Compare two UTF-8 strings in ECMAScript UTF-16 code-unit lexicographic order
/// (exact match for JS `a < b ? -1 : a > b ? 1 : 0` and `Array.prototype.sort()`).
pub fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Serialize a `serde_json::Value` into canonical JSON matching `src/lib/bundle.ts::canonicalJson`.
pub fn canonical_json_value(value: &serde_json::Value) -> Result<String, CoreError> {
    let mut out = String::new();
    write_canonical_value(value, &mut out)?;
    Ok(out)
}

/// Serialize any `Serialize` type into canonical JSON matching `src/lib/bundle.ts::canonicalJson`.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, CoreError> {
    let val = serde_json::to_value(value)
        .map_err(|e| CoreError::InvalidInput(format!("serialize for canonical_json: {e}")))?;
    canonical_json_value(&val)
}

/// Format a finite IEEE-754 `f64` identically to ECMAScript `Number::toString` (ECMA-262 §6.1.6.1.20 /
/// RFC 8785 §3.2.2.3).
fn write_ecmascript_f64(f: f64, out: &mut String) -> Result<(), CoreError> {
    if !f.is_finite() {
        return Err(CoreError::InvalidInput(
            "non-finite JSON number cannot be canonicalized".into(),
        ));
    }
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    let abs_f = if f < 0.0 {
        out.push('-');
        -f
    } else {
        f
    };

    // The locked `serde_json` formatter (`zmij`) supplies shortest round-trip digits with ties to
    // even; apply ECMAScript's decimal and exponent layout separately (`10^-6 <= |x| < 10^21`).
    let raw = serde_json::to_string(&abs_f)
        .map_err(|e| CoreError::InvalidInput(format!("format JSON float: {e}")))?;
    let (mantissa, explicit_exp) = match raw.split_once(['e', 'E']) {
        Some((m, e_str)) => {
            let e: i32 = e_str
                .parse()
                .map_err(|_| CoreError::InvalidInput("invalid float exponent".into()))?;
            (m, e)
        }
        None => (raw.as_str(), 0i32),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => (i, f),
        None => (mantissa, ""),
    };
    let mut combined = String::with_capacity(int_part.len() + frac_part.len());
    for b in int_part.bytes().chain(frac_part.bytes()) {
        if !b.is_ascii_digit() {
            return Err(CoreError::InvalidInput("invalid float mantissa digit".into()));
        }
        combined.push(char::from(b));
    }
    let lead_zeros = combined.bytes().take_while(|&b| b == b'0').count();
    let trimmed = combined[lead_zeros..].trim_end_matches('0');
    if trimmed.is_empty() {
        return Err(CoreError::InvalidInput("empty float mantissa".into()));
    }
    let int_len = i32::try_from(int_part.len())
        .map_err(|_| CoreError::InvalidInput("float integer length overflow".into()))?;
    let lead_zeros_i32 = i32::try_from(lead_zeros)
        .map_err(|_| CoreError::InvalidInput("float leading zero count overflow".into()))?;
    let k = i32::try_from(trimmed.len())
        .map_err(|_| CoreError::InvalidInput("float digit count overflow".into()))?;
    let n = int_len
        .checked_sub(lead_zeros_i32)
        .and_then(|v| v.checked_add(explicit_exp))
        .ok_or_else(|| CoreError::InvalidInput("float exponent overflow".into()))?;

    if (k..=21).contains(&n) {
        out.push_str(trimmed);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if (1..=21).contains(&n) {
        let split = usize::try_from(n)
            .map_err(|_| CoreError::InvalidInput("float decimal position overflow".into()))?;
        out.push_str(&trimmed[..split]);
        out.push('.');
        out.push_str(&trimmed[split..]);
    } else if (-5..=0).contains(&n) {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(trimmed);
    } else {
        let sci_exp = n
            .checked_sub(1)
            .ok_or_else(|| CoreError::InvalidInput("scientific exponent overflow".into()))?;
        out.push_str(&trimmed[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&trimmed[1..]);
        }
        out.push('e');
        if sci_exp >= 0 {
            out.push('+');
            out.push_str(&sci_exp.to_string());
        } else {
            out.push('-');
            out.push_str(&sci_exp.unsigned_abs().to_string());
        }
    }
    Ok(())
}

fn write_canonical_value(value: &serde_json::Value, out: &mut String) -> Result<(), CoreError> {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(true) => out.push_str("true"),
        serde_json::Value::Bool(false) => out.push_str("false"),
        serde_json::Value::Number(n) => {
            let f = n.as_f64().ok_or_else(|| {
                CoreError::InvalidInput("JSON number cannot be represented as finite binary64".into())
            })?;
            write_ecmascript_f64(f, out)?;
        }
        serde_json::Value::String(s) => {
            let escaped = serde_json::to_string(s)
                .map_err(|e| CoreError::InvalidInput(format!("escape JSON string: {e}")))?;
            out.push_str(&escaped);
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&str, &serde_json::Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let escaped_k = serde_json::to_string(k)
                    .map_err(|e| CoreError::InvalidInput(format!("escape JSON key: {e}")))?;
                out.push_str(&escaped_k);
                out.push(':');
                write_canonical_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn utf16_key_sort_matches_ecmascript_for_supplementary_vs_bmp() {
        // U+1F600 (UTF-16: [0xD83D, 0xDE00]) sorts BEFORE U+FF00 (UTF-16: [0xFF00]) in JS,
        // whereas UTF-8 / Unicode scalar order puts U+FF00 before U+1F600.
        assert_eq!(cmp_utf16("\u{1F600}", "\u{FF00}"), Ordering::Less);
        assert_eq!(cmp_utf16("\u{E000}", "\u{10000}"), Ordering::Greater);
        assert_eq!(cmp_utf16("a", "b"), Ordering::Less);

        let val = json!({
            "\u{FF00}": "fullwidth",
            "\u{1F600}": "emoji",
            "\u{E000}": "pua",
            "密鸽": "cjk",
            "z": 1,
            "a": [3, {"b": true, "a": null}, "hi\n\"\\/\u{0008}\u{000c}\u{0000}"],
        });
        let got = canonical_json_value(&val).unwrap();
        assert_eq!(
            got,
            "{\"a\":[3,{\"a\":null,\"b\":true},\"hi\\n\\\"\\\\/\\b\\f\\u0000\"],\"z\":1,\"密鸽\":\"cjk\",\"\u{1F600}\":\"emoji\",\"\u{E000}\":\"pua\",\"\u{FF00}\":\"fullwidth\"}"
        );
    }

    #[test]
    fn normalizes_ecmascript_jcs_numbers_and_thresholds() {
        let cases: &[(&str, &str)] = &[
            ("0", "0"),
            ("-0.0", "0"),
            ("1.0", "1"),
            ("310000.0", "310000"),
            ("1e-7", "1e-7"),
            ("1e-6", "0.000001"),
            ("1e-5", "0.00001"),
            ("0.1", "0.1"),
            ("0.9999999999999999", "0.9999999999999999"),
            ("1e15", "1000000000000000"),
            ("1e16", "10000000000000000"),
            ("1e17", "100000000000000000"),
            ("1e20", "100000000000000000000"),
            ("1e21", "1e+21"),
            ("9007199254740991", "9007199254740991"),
            ("9007199254740992", "9007199254740992"),
            ("9007199254740993", "9007199254740992"),
            ("-1e-6", "-0.000001"),
            ("-1e20", "-100000000000000000000"),
            ("-1e21", "-1e+21"),
            ("1.23456789e-6", "0.00000123456789"),
            ("1.23456789e20", "123456789000000000000"),
            ("5e-324", "5e-324"),
            ("1.7976931348623157e308", "1.7976931348623157e+308"),
            ("18446744073709551615", "18446744073709552000"),
            // Halfway shortest-decimal ties (must break to even, matching V8/ECMA-262)
            ("1424953923781206.25", "1424953923781206.2"),
            ("1000000000000000.25", "1000000000000000.2"),
            ("-1424953923781206.25", "-1424953923781206.2"),
        ];
        for (raw, expected) in cases {
            let val: serde_json::Value = serde_json::from_str(raw).unwrap();
            assert_eq!(
                canonical_json_value(&val).unwrap(),
                *expected,
                "JCS number mismatch for {raw}"
            );
        }
        // Verify exact IEEE-754 binary64 halfway bit patterns directly
        for (bits, expected) in [
            (0x4314_3ff3_c1cb_0959u64, "1424953923781206.2"),
            (0x430c_6bf5_2634_0002u64, "1000000000000000.2"),
            (0xc314_3ff3_c1cb_0959u64, "-1424953923781206.2"),
        ] {
            let f = f64::from_bits(bits);
            assert_eq!(canonical_json(&f).unwrap(), expected);
        }
        // Generic canonical_json maps Rust NaN/Infinity via serde_json::to_value -> null (matching JS JSON.stringify)
        assert_eq!(canonical_json(&f64::NAN).unwrap(), "null");
        assert_eq!(canonical_json(&f64::INFINITY).unwrap(), "null");
    }
}
