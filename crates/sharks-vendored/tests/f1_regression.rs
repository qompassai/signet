//! Regression test for RUSTSEC-2024-0398 (audit finding F1), added by
//! the signet vendoring (see VENDORED.md). This file is an *addition*
//! of the vendored copy; it is not upstream code.
//!
//! The stock crate samples every non-constant coefficient from
//! [1, 255], excluding 0. At threshold 2 the share at x = 1 for a byte
//! position is `y = a1 ^ secret` (since a1 * 1 = a1), so `y == secret`
//! at that position happens **iff** the coefficient `a1` was 0 —
//! impossible under the stock sampler, expected ~1/256 of positions
//! under the corrected one. Dealing many 32-byte secrets at t = 2 and
//! counting those positions distinguishes the two samplers with
//! overwhelming margin: stock yields exactly 0; the corrected sampler
//! yields ~25 in 200 dealings, and P(0) under the corrected sampler is
//! (255/256)^6400 < 1e-10.

use sharks::Sharks;

#[test]
fn zero_coefficients_are_reachable_after_the_f1_fix() {
    let sharks = Sharks(2);
    let secret: Vec<u8> = (0_u8..32).map(|i| i ^ 0x5a).collect();
    let mut zero_coefficient_positions = 0_usize;
    let dealings = 200;
    for _ in 0..dealings {
        let first_share = sharks.dealer(&secret).next().expect("dealer yields");
        let share_bytes = Vec::from(&first_share);
        assert_eq!(share_bytes[0], 1, "first dealt share is at x = 1");
        for (position, y) in share_bytes[1..].iter().enumerate() {
            if *y == secret[position] {
                zero_coefficient_positions += 1;
            }
        }
    }
    assert!(
        zero_coefficient_positions > 0,
        "no zero coefficient in {} dealings x 32 positions: \
         the [1, 255] sampler (RUSTSEC-2024-0398) appears to be back",
        dealings
    );
}
