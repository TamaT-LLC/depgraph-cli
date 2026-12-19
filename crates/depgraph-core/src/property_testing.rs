//! Generated test cases without a property testing dependency.
//!
//! A property draws its input from [`Choices`]. Every draw is recorded, so a
//! failing case is a list of small integers that can be replayed exactly.
//! Shrinking edits that list, deleting spans and lowering values towards
//! zero, and keeps an edit when the property still fails. Generators do not
//! need their own shrinkers: drawing `0` must give the simplest value
//! (`below`, `chance`, `pick`, `subset` and `shuffle` follow that rule).
//!
//! Environment overrides, for one test at a time:
//!
//! - `DEPGRAPH_PROPERTY_CASES`: how many cases to run.
//! - `DEPGRAPH_PROPERTY_SEED`: the run seed; by default it is derived from
//!   the property name, so every run of a test sees the same cases.
//! - `DEPGRAPH_PROPERTY_REPLAY`: a comma-separated choice list from a
//!   failure report; runs only that case.

use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};

const MAX_DRAWS: usize = 100_000;
const MAX_SHRINK_RUNS: usize = 2_000;

/// splitmix64, used to expand a seed into generator state.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut mixed = *state;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ (mixed >> 31)
}

/// xoshiro256**, seeded with splitmix64.
struct Xoshiro256([u64; 4]);

impl Xoshiro256 {
    fn new(seed: u64) -> Self {
        let mut state = seed;
        Self(std::array::from_fn(|_| splitmix64(&mut state)))
    }

    fn next(&mut self) -> u64 {
        let state = &mut self.0;
        let result = state[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let shifted = state[1] << 17;
        state[2] ^= state[0];
        state[3] ^= state[1];
        state[1] ^= state[2];
        state[0] ^= state[3];
        state[2] ^= shifted;
        state[3] = state[3].rotate_left(45);
        result
    }

    /// Uniform in `0..bound`, by rejecting the biased tail.
    fn below(&mut self, bound: u64) -> u64 {
        let threshold = bound.wrapping_neg() % bound;
        loop {
            let value = self.next();
            if value >= threshold {
                return value % bound;
            }
        }
    }
}

/// The source a property draws its input from.
pub(crate) struct Choices {
    random: Option<Xoshiro256>,
    replay: Vec<u64>,
    drawn: Vec<u64>,
}

impl Choices {
    fn random(seed: u64) -> Self {
        Self {
            random: Some(Xoshiro256::new(seed)),
            replay: Vec::new(),
            drawn: Vec::new(),
        }
    }

    fn replay(choices: &[u64]) -> Self {
        Self {
            random: None,
            replay: choices.to_vec(),
            drawn: Vec::new(),
        }
    }

    /// An integer in `0..bound`; `0` is the simplest.
    pub(crate) fn below(&mut self, bound: usize) -> usize {
        assert!(bound > 0, "a draw needs a non-empty range");
        assert!(
            self.drawn.len() < MAX_DRAWS,
            "a case drew more than {MAX_DRAWS} values"
        );
        let bound = bound as u64;
        let value = match &mut self.random {
            Some(random) => random.below(bound),
            None => self
                .replay
                .get(self.drawn.len())
                .copied()
                .unwrap_or(0)
                .min(bound - 1),
        };
        self.drawn.push(value);
        value as usize
    }

    /// `true` with probability `percent`/100; the simplest is `false`.
    pub(crate) fn chance(&mut self, percent: usize) -> bool {
        self.below(100) >= 100 - percent.min(100)
    }

    /// One of `values`; the simplest is the first.
    pub(crate) fn pick<'a, T>(&mut self, values: &'a [T]) -> &'a T {
        &values[self.below(values.len())]
    }

    /// The values each kept with probability `percent`/100; the simplest is none.
    pub(crate) fn subset<T: Clone>(&mut self, values: &[T], percent: usize) -> Vec<T> {
        values
            .iter()
            .filter(|_| self.chance(percent))
            .cloned()
            .collect()
    }

    /// A permutation of `values`; the simplest is their order.
    pub(crate) fn shuffle<T>(&mut self, values: &mut [T]) {
        for index in (1..values.len()).rev() {
            let other = index - self.below(index + 1);
            values.swap(index, other);
        }
    }
}

/// Run `property` on generated cases; panic with a replayable report on the
/// smallest failing case found. Returns the number of cases run.
pub(crate) fn check(
    name: &str,
    cases: usize,
    property: impl Fn(&mut Choices) -> anyhow::Result<()>,
) -> usize {
    let outcome = |choices: &mut Choices| -> Result<(), String> {
        match catch_unwind(AssertUnwindSafe(|| property(choices))) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(format!("{error:#}")),
            Err(payload) => Err(payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| {
                    payload
                        .downcast_ref::<&str>()
                        .map(|text| (*text).to_owned())
                })
                .unwrap_or_else(|| "panic".to_owned())),
        }
    };
    if let Some(replay) = env_choices("DEPGRAPH_PROPERTY_REPLAY") {
        if let Err(cause) = outcome(&mut Choices::replay(&replay)) {
            panic!("{}", report(name, "replay", &replay, 0, &cause));
        }
        return 1;
    }
    let seed = env_number("DEPGRAPH_PROPERTY_SEED").unwrap_or_else(|| name_seed(name));
    let cases = env_number("DEPGRAPH_PROPERTY_CASES").map_or(cases, |value| value as usize);
    for case in 0..cases {
        let mut choices = Choices::random(case_seed(seed, case));
        if outcome(&mut choices).is_ok() {
            continue;
        }
        let (shrunk, runs) = shrink(choices.drawn, |candidate| {
            let mut replayed = Choices::replay(candidate);
            outcome(&mut replayed).err().map(|_| replayed.drawn)
        });
        let cause = outcome(&mut Choices::replay(&shrunk))
            .expect_err("the shrunk case fails as it did while shrinking");
        let origin = format!("seed {seed}, case {case}");
        panic!("{}", report(name, &origin, &shrunk, runs, &cause));
    }
    cases
}

/// The run seed when none is given: FNV-1a of the property name.
fn name_seed(name: &str) -> u64 {
    name.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

fn case_seed(seed: u64, case: usize) -> u64 {
    let mut state = seed ^ (case as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    splitmix64(&mut state)
}

fn env_number(name: &str) -> Option<u64> {
    let value = std::env::var(name).ok()?;
    Some(
        value
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("{name} must be an unsigned integer, not {value:?}")),
    )
}

fn env_choices(name: &str) -> Option<Vec<u64>> {
    let value = std::env::var(name).ok()?;
    Some(
        parse_choices(&value).unwrap_or_else(|| panic!("{name} must list integers, not {value:?}")),
    )
}

fn parse_choices(value: &str) -> Option<Vec<u64>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| part.parse().ok())
        .collect()
}

fn format_choices(choices: &[u64]) -> String {
    choices
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn report(name: &str, origin: &str, choices: &[u64], runs: usize, cause: &str) -> String {
    let mut text = format!("property {name:?} failed ({origin})");
    if runs > 0 {
        let _ = write!(text, ", shrunk in {runs} runs");
    }
    let _ = write!(
        text,
        "\nreplay: DEPGRAPH_PROPERTY_REPLAY={}\ncause: {cause}",
        format_choices(choices)
    );
    text
}

/// Whether `left` is simpler: fewer draws, then smaller draws.
fn simpler(left: &[u64], right: &[u64]) -> bool {
    (left.len(), left) < (right.len(), right)
}

/// Shrink a failing choice list. `fails` replays a candidate and returns the
/// choices it drew when the property still fails. Returns the simplest
/// failing list found and the number of replays.
fn shrink(start: Vec<u64>, mut fails: impl FnMut(&[u64]) -> Option<Vec<u64>>) -> (Vec<u64>, usize) {
    let mut best = start;
    let mut runs = 0;
    let mut attempt = |candidate: Vec<u64>, best: &mut Vec<u64>, runs: &mut usize| -> bool {
        if *runs >= MAX_SHRINK_RUNS || !simpler(&candidate, best) {
            return false;
        }
        *runs += 1;
        match fails(&candidate) {
            Some(drawn) if simpler(&drawn, best) => {
                *best = drawn;
                true
            }
            _ => false,
        }
    };
    loop {
        let before = best.clone();
        for size in [8, 4, 2, 1] {
            let mut start = 0;
            while start + size <= best.len() {
                let mut candidate = best.clone();
                candidate.drain(start..start + size);
                // Deleting elements of a collection also needs its drawn
                // length lowered, which is usually the draw just before.
                let mut shorter = candidate.clone();
                let lowered = start
                    .checked_sub(1)
                    .and_then(|before| shorter.get_mut(before))
                    .filter(|value| **value > 0)
                    .map(|value| *value -= 1)
                    .is_some();
                let shrunk = attempt(candidate, &mut best, &mut runs)
                    || (lowered && attempt(shorter, &mut best, &mut runs));
                if !shrunk {
                    start += 1;
                }
            }
        }
        let mut index = 0;
        while index < best.len() {
            // Binary search for the smallest value that still fails. A
            // replay can draw fewer values, so `best` may get shorter.
            let (mut low, mut high) = (0, best[index]);
            while low < high && index < best.len() {
                let middle = low + (high - low) / 2;
                let mut candidate = best.clone();
                candidate[index] = middle;
                if attempt(candidate, &mut best, &mut runs) {
                    high = best.get(index).copied().unwrap_or(0).min(middle);
                } else {
                    low = middle + 1;
                }
            }
            index += 1;
        }
        if best == before || runs >= MAX_SHRINK_RUNS {
            return (best, runs);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_generator_matches_the_reference_sequences() {
        // Computed with an independent splitmix64 + xoshiro256** implementation.
        for (seed, expected) in [
            (
                0,
                [
                    11_091_344_671_253_066_420,
                    13_793_997_310_169_335_082,
                    1_900_383_378_846_508_768,
                ],
            ),
            (
                42,
                [
                    1_546_998_764_402_558_742,
                    6_990_951_692_964_543_102,
                    12_544_586_762_248_559_009,
                ],
            ),
        ] {
            let mut random = Xoshiro256::new(seed);
            assert_eq!(
                [random.next(), random.next(), random.next()],
                expected,
                "seed {seed}"
            );
        }
    }

    #[test]
    fn draws_stay_in_range_and_replay_exactly() {
        let mut random = Choices::random(7);
        let values = (1..200)
            .map(|bound| random.below(bound))
            .collect::<Vec<_>>();
        assert!(values.iter().zip(1..).all(|(value, bound)| *value < bound));
        let mut replayed = Choices::replay(&random.drawn);
        assert_eq!(
            (1..200)
                .map(|bound| replayed.below(bound))
                .collect::<Vec<_>>(),
            values
        );
        // A replay past its end, or above a bound, gives the simplest value.
        let mut short = Choices::replay(&[9]);
        assert_eq!((short.below(3), short.below(3)), (2, 0));
    }

    #[test]
    fn the_simplest_draws_give_the_simplest_values() {
        let mut zeros = Choices::replay(&[]);
        assert!(!zeros.chance(99));
        assert_eq!(*zeros.pick(&["first", "second"]), "first");
        assert!(zeros.subset(&[1, 2, 3], 99).is_empty());
        let mut order = [1, 2, 3, 4];
        zeros.shuffle(&mut order);
        assert_eq!(order, [1, 2, 3, 4]);
    }

    #[test]
    fn a_failure_shrinks_to_the_smallest_case_and_reports_how_to_replay_it() {
        // Fails when any of up to 20 values below 1,000 is at least 600.
        let property = |choices: &mut Choices| -> anyhow::Result<()> {
            let length = choices.below(20);
            let values = (0..length)
                .map(|_| choices.below(1_000))
                .collect::<Vec<_>>();
            anyhow::ensure!(
                values.iter().all(|value| *value < 600),
                "too large: {values:?}"
            );
            Ok(())
        };
        let report = catch_unwind(AssertUnwindSafe(|| check("too large", 200, property)))
            .expect_err("some generated case fails");
        let report = report
            .downcast_ref::<String>()
            .expect("the report is a formatted message");
        // One value, exactly at the boundary.
        assert!(
            report.contains("replay: DEPGRAPH_PROPERTY_REPLAY=1,600\n"),
            "{report}"
        );
        assert!(report.contains("cause: too large: [600]"), "{report}");
        assert!(report.contains("seed "), "{report}");
    }

    #[test]
    fn a_passing_property_runs_every_case() {
        assert_eq!(
            check("passes", 50, |choices| {
                choices.below(10);
                Ok(())
            }),
            50
        );
    }

    #[test]
    fn choice_lists_round_trip_through_the_report_format() {
        assert_eq!(
            parse_choices(&format_choices(&[0, 7, 12])),
            Some(vec![0, 7, 12])
        );
        assert_eq!(parse_choices(" 1, 2 ,"), Some(vec![1, 2]));
        assert_eq!(parse_choices("1,x"), None);
    }
}
