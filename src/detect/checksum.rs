//! The two checks that turn a digit-shaped match into a real finding.
//!
//! Both exist to keep the false-positive rate low enough that masking can be
//! on by default. A sixteen-digit order number is not a card, and a twenty-two
//! character string beginning `DE89` is not an account unless it checks out.

/// The Luhn checksum (ISO/IEC 7812-1). True when `digits` is a well-formed
/// card number.
pub fn luhn(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    let mut length = 0usize;

    for character in digits.chars().rev() {
        let Some(digit) = character.to_digit(10) else {
            return false;
        };

        length += 1;

        let value = if double {
            let doubled = digit * 2;

            if doubled > 9 {
                doubled - 9
            } else {
                doubled
            }
        } else {
            digit
        };

        sum += value;
        double = !double;
    }

    // The shortest issued card number is 13 digits and the longest is 19.
    // Without the bound, "0" passes.
    (13..=19).contains(&length) && sum % 10 == 0
}

/// A card number only counts if its first digits belong to an issuer range.
/// Checked alongside Luhn, because a random Luhn-valid sixteen-digit number
/// occurs once in ten tries.
pub fn card_issuer(digits: &str) -> Option<&'static str> {
    let two: u32 = digits.get(..2)?.parse().ok()?;
    let four: u32 = digits.get(..4).and_then(|p| p.parse().ok()).unwrap_or(0);

    match () {
        _ if digits.starts_with('4') => Some("Visa"),
        _ if (51..=55).contains(&two) || (2221..=2720).contains(&four) => Some("Mastercard"),
        _ if two == 34 || two == 37 => Some("American Express"),
        _ if four == 6011 || two == 65 || (644..=649).contains(&(four / 10)) => Some("Discover"),
        _ if (3528..=3589).contains(&four) => Some("JCB"),
        _ if two == 36 || two == 38 || (300..=305).contains(&(four / 10)) => Some("Diners Club"),
        _ if two == 62 => Some("UnionPay"),
        _ => None,
    }
}

/// The ISO 13616 mod-97 check. The country prefix and check digits are moved
/// to the end, letters become two-digit numbers, and the result must be 1 mod
/// 97.
pub fn iban(candidate: &str) -> bool {
    let compact: String = candidate
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();

    if !(15..=34).contains(&compact.chars().count()) {
        return false;
    }

    if !compact.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }

    let bytes = compact.as_bytes();

    // Two letters, then two digits.
    if !bytes[0].is_ascii_alphabetic()
        || !bytes[1].is_ascii_alphabetic()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }

    let rearranged = format!("{}{}", &compact[4..], &compact[..4]);
    let mut remainder = 0u32;

    for character in rearranged.chars() {
        let upper = character.to_ascii_uppercase();

        if upper.is_ascii_digit() {
            remainder = (remainder * 10 + (upper as u32 - '0' as u32)) % 97;
        } else if upper.is_ascii_uppercase() {
            // A = 10 … Z = 35, fed in as two decimal digits.
            let value = upper as u32 - 'A' as u32 + 10;

            remainder = (remainder * 100 + value) % 97;
        } else {
            return false;
        }
    }

    remainder == 1
}

/// Strips the separators a human types inside a card or account number.
pub fn digits_only(value: &str) -> String {
    value.chars().filter(char::is_ascii_digit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_published_card_test_numbers() {
        // The test numbers the card networks publish for exactly this purpose.
        for number in [
            "4242424242424242",
            "4000056655665556",
            "5555555555554444",
            "2223003122003222",
            "378282246310005",
            "6011111111111117",
            "3566002020360505",
            "6200000000000005",
        ] {
            assert!(luhn(number), "{number} should pass Luhn");
            assert!(
                card_issuer(number).is_some(),
                "{number} should have an issuer"
            );
        }
    }

    #[test]
    fn rejects_a_number_that_is_only_card_shaped() {
        // One digit changed in a valid number.
        assert!(!luhn("4242424242424243"));
        // An order number of the right length.
        assert!(!luhn("1234567890123456"));
        // Too short and too long.
        assert!(!luhn("424242424242"));
        assert!(!luhn("42424242424242424242"));
        assert!(!luhn("0"));
        assert!(!luhn(""));
        assert!(!luhn("4242-4242-4242-4242"));
    }

    #[test]
    fn requires_an_issuer_range_as_well_as_the_checksum() {
        // Luhn-valid and the right length, but in no issuer's range, so it is
        // far more likely to be an identifier that happens to check out.
        let candidate = "9999999999999995";

        assert!(luhn(candidate));
        assert_eq!(card_issuer(candidate), None);
    }

    #[test]
    fn accepts_the_published_iban_examples() {
        for account in [
            "GB82WEST12345698765432",
            "DE89370400440532013000",
            "FR1420041010050500013M02606",
            "RO49AAAA1B31007593840000",
            "NL91ABNA0417164300",
            "BE68539007547034",
        ] {
            assert!(iban(account), "{account} should pass mod-97");
        }
    }

    #[test]
    fn rejects_a_wrong_check_digit_and_the_wrong_shape() {
        assert!(!iban("GB82WEST12345698765431"));
        assert!(!iban("DE89370400440532013001"));
        // No country letters, no check digits, too short, punctuation.
        assert!(!iban("1234370400440532013000"));
        assert!(!iban("DEXX370400440532013000"));
        assert!(!iban("DE89"));
        assert!(!iban("DE89-3704-0044-0532-0130-00"));
    }

    #[test]
    fn ignores_the_spaces_a_human_types_in_an_iban() {
        assert!(iban("DE89 3704 0044 0532 0130 00"));
    }

    #[test]
    fn strips_separators_from_a_written_number() {
        assert_eq!(digits_only("4242-4242 4242.4242"), "4242424242424242");
    }
}
