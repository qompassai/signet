use sharks::{Share, Sharks};
use std::convert::TryFrom;
use std::io::Write;

mod vectors;
use vectors::*;

fn share_from(x: u8, y: &[u8]) -> Share {
    let mut bytes = vec![x];
    bytes.extend_from_slice(y);
    Share::try_from(bytes.as_slice()).unwrap()
}

fn pick(shares: &[(u8, &[u8])], xs: &[u8]) -> Vec<Share> {
    xs.iter()
        .map(|x| {
            let (_, y) = shares.iter().find(|(sx, _)| sx == x).unwrap();
            share_from(*x, y)
        })
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{:02x}", v)).collect()
}

fn main() {
    let mut fails = 0;
    let mut check = |name: &str, cond: bool, detail: String| {
        println!("[{}] {} -- {}", if cond { "PASS" } else { "FAIL" }, name, detail);
        if !cond {
            fails += 1;
        }
    };

    // ---------- Known-answer tests: independent Python vectors -> crate recover
    let s = Sharks(THRESH_A);
    let r = s.recover(&pick(SHARES_A, &[1, 2])).unwrap();
    check("KAT-A (t=2, shares 1,2)", r == SECRET_A, format!("got {}", hex(&r)));
    let r = s.recover(&pick(SHARES_A, &[3, 5])).unwrap();
    check("KAT-A (t=2, shares 3,5)", r == SECRET_A, format!("got {}", hex(&r)));
    let r = s.recover(&pick(SHARES_A, &[1, 2, 4])).unwrap();
    check("KAT-A (extra share beyond threshold)", r == SECRET_A, format!("got {}", hex(&r)));

    let s = Sharks(THRESH_B);
    let r = s.recover(&pick(SHARES_B, &[2, 5, 7])).unwrap();
    check("KAT-B (t=3, shares 2,5,7)", r == SECRET_B, format!("got {}", hex(&r)));
    let r = s.recover(&pick(SHARES_B, &[1, 2, 3, 4])).unwrap();
    check("KAT-B (t=3, 4 shares)", r == SECRET_B, format!("got {}", hex(&r)));

    let s = Sharks(THRESH_C);
    let r = s.recover(&pick(SHARES_C, &[1, 3])).unwrap();
    check("KAT-C (t=2, 32-byte secret)", r == SECRET_C, format!("got {}", hex(&r)));

    // ---------- Cross-direction: crate deals, dump shares for Python recovery
    let secret: Vec<u8> = (0u8..32).map(|i| i ^ 0xA5).collect();
    let s = Sharks(3);
    let dealt: Vec<Share> = s.dealer(&secret).take(5).collect();
    let r = s.recover(&dealt[..3]).unwrap();
    check("crate self round-trip t=3/5", r == secret, String::new());
    let mut f = std::fs::File::create("crate_dealt_shares.json").unwrap();
    let parts: Vec<String> = dealt
        .iter()
        .map(|sh| {
            let b = Vec::from(sh);
            format!(
                "{{\"x\": {}, \"y\": [{}]}}",
                b[0],
                b[1..].iter().map(|v| v.to_string()).collect::<Vec<_>>().join(",")
            )
        })
        .collect();
    writeln!(f, "{{\"secret\": [{}], \"shares\": [{}]}}",
        secret.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(","),
        parts.join(",")).unwrap();
    println!("[INFO] crate-dealt shares dumped to crate_dealt_shares.json for Python cross-recovery");

    // ---------- Adversarial battery. Each prints the OBSERVED behaviour.
    // 1. Duplicate share with >= threshold distinct x values present.
    let s = Sharks(2);
    let mut dup = pick(SHARES_A, &[1, 2]);
    dup.push(share_from(2, SHARES_A.iter().find(|(x, _)| *x == 2).unwrap().1));
    match s.recover(&dup) {
        Ok(v) => println!("[ADV] duplicate share (x=2 twice, t=2): Ok({}) -- correct={} (silent corruption if false)",
            hex(&v), v == SECRET_A),
        Err(e) => println!("[ADV] duplicate share (x=2 twice, t=2): Err({})", e),
    }

    // 2. x=0 share dictates the reconstruction (predicted by the algebra:
    //    its own Lagrange term is y, every other term gains a 0 factor).
    let forged = share_from(0, &[0xEE]);
    let genuine = pick(SHARES_A, &[1]);
    let mut set = vec![forged];
    set.extend(genuine);
    match s.recover(&set) {
        Ok(v) => println!("[ADV] x=0 share + 1 genuine (t=2): Ok({}) -- attacker-chosen 0xee wins: {}", hex(&v), v == vec![0xEE]),
        Err(e) => println!("[ADV] x=0 share: Err({})", e),
    }

    // 3. Sharks(0): every dealt share IS the secret; any single share recovers.
    let s0 = Sharks(0);
    let dealt0: Vec<Share> = s0.dealer(&[0x53, 0x21]).take(3).collect();
    let b0 = Vec::from(&dealt0[0]);
    println!("[ADV] Sharks(0) dealt share bytes: {} (secret was 5321) -- share==secret: {}",
        hex(&b0), b0[1..] == [0x53, 0x21]);
    println!("[ADV] Sharks(0) recover of a single share: {:?}", s0.recover(&dealt0[..1]).map(|v| hex(&v)));

    // 4. Sharks(1): same semantics.
    let s1 = Sharks(1);
    let dealt1: Vec<Share> = s1.dealer(&[0x53, 0x21]).take(2).collect();
    let b1 = Vec::from(&dealt1[1]);
    println!("[ADV] Sharks(1) dealt share #2 bytes: {} -- share==secret: {}", hex(&b1), b1[1..] == [0x53, 0x21]);

    // 5. Mixed dealings: share 1 from dealing A, share 2 from a different secret.
    let s = Sharks(2);
    let other: Vec<Share> = s.dealer(&[0x77]).take(2).collect();
    let mixed = vec![pick(SHARES_A, &[1]).remove(0), other[1].clone()];
    match s.recover(&mixed) {
        Ok(v) => println!("[ADV] mixed dealings (t=2): Ok({}) -- equals neither secret (A=53, other=77)", hex(&v)),
        Err(e) => println!("[ADV] mixed dealings: Err({})", e),
    }

    // 6. Tampered share (malleability): flip one y bit of share 1.
    let mut t = pick(SHARES_A, &[1, 2]);
    let mut tb = Vec::from(&t[0]);
    tb[1] ^= 0x01;
    t[0] = Share::try_from(tb.as_slice()).unwrap();
    match s.recover(&t) {
        Ok(v) => println!("[ADV] one flipped bit in share 1: Ok({}) -- silently wrong: {}", hex(&v), v != SECRET_A),
        Err(e) => println!("[ADV] tampered share: Err({})", e),
    }

    // 7. Error paths that SHOULD refuse.
    println!("[ADV] below threshold (1 of t=2): {:?}", s.recover(&pick(SHARES_A, &[1])).map(|v| hex(&v)));
    println!("[ADV] empty share set: {:?}", s.recover(&[] as &[Share]).map(|v| hex(&v)));
    let bad_len = vec![share_from(1, &[0x99]), share_from(2, &[0xDA, 0x00])];
    println!("[ADV] mismatched share lengths: {:?}", s.recover(&bad_len).map(|v| hex(&v)));
    println!("[ADV] Share::try_from 1-byte input: {:?}", Share::try_from(&[7u8][..]).map(|_| "Ok"));
    println!("[ADV] Share::try_from x=0 accepted: {:?}", Share::try_from(&[0u8, 0x42][..]).is_ok());

    // 8. Dealer share count ceiling.
    let s = Sharks(2);
    let n = s.dealer(&[0x01]).count();
    println!("[ADV] dealer iterator yields {} shares (docs claim max 256)", n);

    println!("KAT failures: {}", fails);
    std::process::exit(if fails == 0 { 0 } else { 1 });
}
