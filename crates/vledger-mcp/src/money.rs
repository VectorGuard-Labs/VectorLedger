//! Display formatting for minor-unit amounts, shared by every MCP tool.

/// Currencies with no minor unit: the amount is already in whole units.
const ZERO_DECIMAL_CURRENCIES: [&str; 5] = ["JPY", "KRW", "VND", "CLP", "IDR"];

/// Format a minor-unit amount as `<currency> <amount>` with thousands
/// separators, e.g. `-596920313, "GBP"` → `GBP -5,969,203.13`.
pub(crate) fn format_amount(minor_units: impl Into<i128>, currency: &str) -> String {
    let minor_units: i128 = minor_units.into();
    let sign = if minor_units < 0 { "-" } else { "" };
    let magnitude = minor_units.unsigned_abs();
    if ZERO_DECIMAL_CURRENCIES.contains(&currency) {
        return format!("{currency} {sign}{}", group_thousands(magnitude));
    }
    format!(
        "{currency} {sign}{}.{:02}",
        group_thousands(magnitude / 100),
        magnitude % 100
    )
}

fn group_thousands(value: u128) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::format_amount;

    #[test]
    fn formats_two_decimal_currencies() {
        assert_eq!(format_amount(-596_920_313_i64, "GBP"), "GBP -5,969,203.13");
        assert_eq!(format_amount(100_000_i64, "USD"), "USD 1,000.00");
        assert_eq!(format_amount(5_i64, "USD"), "USD 0.05");
        assert_eq!(format_amount(0_i64, "EUR"), "EUR 0.00");
    }

    #[test]
    fn keeps_the_sign_below_one_unit() {
        assert_eq!(format_amount(-50_i64, "USD"), "USD -0.50");
        assert_eq!(format_amount(-1_i64, "USD"), "USD -0.01");
    }

    #[test]
    fn formats_zero_decimal_currencies() {
        assert_eq!(format_amount(-150_000_i64, "JPY"), "JPY -150,000");
    }

    #[test]
    fn handles_i128_extremes() {
        assert_eq!(format_amount(i128::MIN, "USD").chars().next(), Some('U'));
        assert!(format_amount(i128::MIN, "USD").contains('-'));
    }
}
