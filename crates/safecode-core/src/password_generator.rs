use crate::crypto::{random_bytes, CryptoError};
use zeroize::Zeroizing;

#[derive(Default)]
struct Sampler {
    remaining: Zeroizing<Vec<u8>>,
}

impl Sampler {
    fn index(&mut self, count: usize) -> Result<usize, CryptoError> {
        if !(1..=256).contains(&count) {
            return Err(CryptoError::InvalidInput);
        }
        let limit = 256 - 256 % count;
        loop {
            if self.remaining.is_empty() {
                self.remaining.resize(256, 0);
                random_bytes(&mut self.remaining)?;
            }
            let byte = self.remaining.pop().unwrap() as usize;
            if byte < limit {
                return Ok(byte % count);
            }
        }
    }
}

pub fn password(length: usize, pools: &[&str]) -> Result<String, CryptoError> {
    let combined = pools.concat();
    if length > 128
        || length < pools.len()
        || pools.iter().any(|pool| pool.is_empty() || !pool.is_ascii())
        || !(1..=256).contains(&combined.len())
    {
        return Err(CryptoError::InvalidInput);
    }
    let mut sampler = Sampler::default();
    let mut result = Zeroizing::new(Vec::with_capacity(length));
    for pool in pools {
        result.push(pool.as_bytes()[sampler.index(pool.len())?]);
    }
    while result.len() < length {
        result.push(combined.as_bytes()[sampler.index(combined.len())?]);
    }
    for i in (1..result.len()).rev() {
        result.swap(i, sampler.index(i + 1)?);
    }
    Ok(String::from_utf8(std::mem::take(&mut *result)).expect("pools are ASCII"))
}

pub fn passphrase(
    count: usize,
    wordlist: &[&str],
    separator: &str,
    capitalize: bool,
    include_number: bool,
) -> Result<String, CryptoError> {
    if !(3..=12).contains(&count) || wordlist.iter().any(|word| !word.is_ascii()) {
        return Err(CryptoError::InvalidInput);
    }
    let mut sampler = Sampler::default();
    let mut words = Zeroizing::new(Vec::with_capacity(count));
    for _ in 0..count {
        let mut word = wordlist[sampler.index(wordlist.len())?].to_owned();
        if capitalize {
            if let Some(first) = word.get_mut(..1) {
                first.make_ascii_uppercase();
            }
        }
        words.push(word);
    }
    if include_number {
        let index = sampler.index(count)?;
        words[index].push_str(&(10 + sampler.index(90)?).to_string());
    }
    Ok(words.join(separator))
}

#[derive(serde::Serialize)]
pub struct PasswordStrength {
    pub score: u8,
    pub entropy_bits: f64,
    pub feedback: u8,
}

/// Scores UTF-16 code units to match the Flutter estimator.
/// Feedback bits, from least significant: empty, short, mixed case, digit,
/// symbol, repeated character.
pub fn evaluate_strength(password: &[u16]) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength {
            score: 0,
            entropy_bits: 0.0,
            feedback: 1,
        };
    }

    let mut classes = [false; 4];
    let mut seen = Zeroizing::new([0u32; 2048]);
    let mut unique = 0;
    for &unit in password {
        let class = match unit {
            97..=122 => 0,
            65..=90 => 1,
            48..=57 => 2,
            _ => 3,
        };
        classes[class] = true;
        let word = &mut seen[usize::from(unit / 32)];
        let bit = 1 << (unit % 32);
        if *word & bit == 0 {
            unique += 1;
            *word |= bit;
        }
    }
    let pool: u32 = classes
        .into_iter()
        .zip([26, 26, 10, 32])
        .filter_map(|(present, size)| present.then_some(size))
        .sum();
    let len = password.len();
    let raw = len as f64 * (f64::from(pool).ln() / std::f64::consts::LN_2);
    let mut entropy = raw * (0.5 + 0.5 * (unique as f64 / len as f64));
    let mut feedback = 0;
    if len < 12 {
        entropy *= 0.75;
        feedback |= 1 << 1;
    }
    if !classes[0] || !classes[1] {
        feedback |= 1 << 2;
    }
    if !classes[2] {
        feedback |= 1 << 3;
    }
    if !classes[3] && len < 16 {
        feedback |= 1 << 4;
    }
    if password.windows(3).any(|run| {
        // The Dart RegExp dot does not match line terminators.
        !matches!(run[0], 10 | 13 | 0x2028 | 0x2029) && run[0] == run[1] && run[1] == run[2]
    }) {
        entropy *= 0.8;
        feedback |= 1 << 5;
    }
    let score = ((entropy / 100.0) * 100.0).round().clamp(0.0, 100.0) as u8;
    // Dart rounds exact decimal ties away from zero.
    let entropy_bits = if matches!(entropy.fract(), 0.25 | 0.75) {
        (entropy * 10.0).round() / 10.0
    } else {
        format!("{entropy:.1}").parse().expect("finite entropy")
    };
    PasswordStrength {
        score,
        entropy_bits,
        feedback,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sampler_discards_values_that_would_bias_the_result() {
        let mut sampler = Sampler {
            remaining: Zeroizing::new(vec![9, 250, 255]),
        };
        assert_eq!(sampler.index(10), Ok(9));
        assert!(sampler.remaining.is_empty());
    }
}
