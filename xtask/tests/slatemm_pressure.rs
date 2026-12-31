//! Host reference for SlateMM §5.2 (#802). No production ABI or clock is required.
//! Run with cargo test -p xtask --test slatemm_pressure -- --nocapture.
#![forbid(unsafe_code)]

type Pages = u64;

#[derive(Clone, Copy, Default)]
struct Share {
    weight: Pages,
    cap: Pages,
}

// The caller has already checked binding, epoch, deadline and uniqueness.
// Only the kernel can supply observed_unmaps and the current mapped-page bound.
#[derive(Clone, Copy, Default)]
struct Reply {
    reported_unmaps: Pages,
    pages_still_returnable: Pages,
}

#[derive(Clone, Copy, Default)]
struct Live {
    mapped: Pages,
    observed_unmaps: Pages,
    reply: Option<Reply>,
}

// Saturate small capacities first, then use largest remainders. Each repeat
// removes at least one binding. Never loop once per page of the deficit.
fn allocate(mut deficit: Pages, shares: &[Share], rotation: usize) -> Vec<Pages> {
    let mut targets = vec![0; shares.len()];
    let mut active: Vec<_> = (0..shares.len())
        .filter(|&i| shares[i].weight > 0 && shares[i].cap > 0)
        .collect();
    while deficit > 0 && !active.is_empty() {
        let total: u128 = active.iter().map(|&i| u128::from(shares[i].weight)).sum();
        let numerator = |i: usize| u128::from(deficit) * u128::from(shares[i].weight);
        if let Some(pos) = active
            .iter()
            .position(|&i| numerator(i) / total >= u128::from(shares[i].cap))
        {
            let i = active.remove(pos);
            targets[i] = shares[i].cap;
            deficit -= targets[i];
            continue;
        }

        let n = shares.len();
        active.sort_by_key(|&i| {
            let tie = (i + n - rotation % n) % n;
            (std::cmp::Reverse(numerator(i) % total), tie)
        });
        let mut extra = deficit;
        for &i in &active {
            // Each quotient is at most the original deficit.
            targets[i] = (numerator(i) / total) as Pages;
            extra -= targets[i];
        }
        for &i in &active {
            if extra == 0 {
                break;
            }
            targets[i] += 1;
            extra -= 1;
        }
        assert_eq!(extra, 0);
        break;
    }
    targets
}

fn first_round(deficit: Pages, n: usize, rotation: usize) -> Vec<Pages> {
    allocate(
        deficit,
        &vec![
            Share {
                weight: 1,
                cap: Pages::MAX
            };
            n
        ],
        rotation,
    )
}

// None is a departed or replaced incarnation. Live without a reply includes
// timeouts and stale replies. Recompute deficit from free frames, never replies.
fn second_round(
    deficit: Pages,
    first: &[Pages],
    bindings: &[Option<Live>],
    rotation: usize,
) -> Vec<Pages> {
    assert_eq!(first.len(), bindings.len());
    let mut shares = vec![Share::default(); first.len()];
    for (i, binding) in bindings.iter().enumerate() {
        if first[i] == 0 {
            continue;
        }
        if let Some(Live {
            mapped,
            observed_unmaps,
            reply: Some(r),
        }) = *binding
        {
            let verified = r.reported_unmaps.min(observed_unmaps);
            let cap = r.pages_still_returnable.min(mapped);
            shares[i] = Share {
                weight: verified.min(cap),
                cap,
            };
        }
    }
    if shares.iter().all(|s| s.weight == 0) {
        // Only unasked original bindings get a probe. Do not retry a stalled peer.
        for (i, binding) in bindings.iter().enumerate() {
            if first[i] == 0 {
                if let Some(live) = binding {
                    shares[i] = Share {
                        weight: 1,
                        cap: live.mapped,
                    };
                }
            }
        }
    }
    allocate(deficit, &shares, rotation)
}

fn returned(pages: Pages, remaining: Pages) -> Option<Live> {
    Some(Live {
        mapped: remaining,
        observed_unmaps: pages,
        reply: Some(Reply {
            reported_unmaps: pages,
            pages_still_returnable: remaining,
        }),
    })
}

#[test]
fn two_equal_yields_one_exhausted() {
    let first = first_round(160, 16, 0);
    assert_eq!(first, [10; 16]);
    let mut bindings = [returned(0, 0); 16];
    bindings[0] = returned(10, 1024 - 10);
    // The app retains unrelated mappings even after exhausting its clean pages.
    bindings[1] = Some(Live {
        mapped: 64,
        ..returned(10, 0).unwrap()
    });

    // Old yield-only rule: both weights are 10, but only storage can respond.
    let old = allocate(
        140,
        &[Share {
            weight: 10,
            cap: Pages::MAX,
        }; 2],
        0,
    );
    assert_eq!(old, [70, 70]);
    let second = second_round(140, &first, &bindings, 0);
    assert_eq!(second[0], 140);
    assert_eq!(&second[1..], &[0; 15]);
    let recovered = |targets: &[Pages]| {
        let returns: Pages = targets
            .iter()
            .zip([1014, 0])
            .map(|(&target, left)| target.min(left))
            .sum();
        20 + returns
    };
    assert_eq!(recovered(&old), 90);
    assert_eq!(recovered(&second), 160);
    println!(
        "160 pages: round one 10 each, 20 returned. Old {old:?} -> 90. New {:?} -> 160.",
        &second[..2]
    );
}

#[test]
fn storage_only_and_nearly_empty_peer() {
    let first = first_round(160, 16, 0);
    let mut bindings = [returned(0, 0); 16];
    bindings[0] = returned(10, 1014);
    let targets = second_round(150, &first, &bindings, 0);
    assert_eq!(targets[0], 150);
    assert_eq!(targets.iter().sum::<Pages>(), 150);

    bindings[1] = returned(10, 1);
    assert_eq!(&second_round(140, &first, &bindings, 0)[..2], &[139, 1]);
    // A smaller deficit distinguishes the capped weight from just a target cap.
    assert_eq!(&second_round(4, &first, &bindings, 0)[..2], &[4, 0]);
}

#[test]
fn whole_native_chunk_can_exceed_the_first_target() {
    let first = first_round(160, 16, 0);
    let mut bindings = [returned(0, 0); 16];
    bindings[0] = returned(10, 1014);
    bindings[1] = returned(16, 0);
    let targets = second_round(160 - 10 - 16, &first, &bindings, 0);
    assert_eq!(targets[0], 134);
    assert_eq!(targets[1], 0);
}

#[test]
fn trust_only_observed_yield_and_remeasured_deficit() {
    let mut bindings = [returned(2, 100); 5];
    let inflated = bindings[0].as_mut().unwrap().reply.as_mut().unwrap();
    inflated.reported_unmaps = Pages::MAX;
    inflated.pages_still_returnable = Pages::MAX;
    bindings[1].as_mut().unwrap().observed_unmaps = 0;
    bindings[2] = None;
    bindings[3].as_mut().unwrap().reply = None;
    let first = [10; 5];
    assert_eq!(second_round(16, &first, &bindings, 0), [8, 0, 0, 0, 8]);
    assert_eq!(second_round(250, &first, &bindings, 0), [100, 0, 0, 0, 100]);
    // A whole-chunk return or unrelated free can already have cleared the deficit.
    assert_eq!(second_round(0, &[1], &[returned(16, 16)], 0), [0]);
}

#[test]
fn rotate_ties_and_probe_only_live_unasked_bindings() {
    assert_eq!(first_round(5, 3, 2), [2, 1, 2]);
    let first = first_round(1, 4, 0);
    let silent = Some(Live {
        mapped: 10,
        ..Live::default()
    });
    let bindings = [silent, None, silent, silent];
    assert_eq!(second_round(1, &first, &bindings, 1), [0, 0, 1, 0]);
    assert_eq!(second_round(1, &[1; 4], &bindings, 0), [0; 4]);
    assert!(first_round(1, 0, 0).is_empty());
    assert!(second_round(1, &[], &[], 0).is_empty());
}

#[test]
fn uncapped_splits_follow_linear_yield_and_rotate_half_page_ties() {
    // For two recipients largest remainder is nearest-integer rounding.
    // Use that independent oracle through second_round so a nonlinear change
    // to either the verified weight or its allocation fails this sweep.
    for a in 1..=16 {
        for b in 1..=16 {
            let bindings = [returned(a, 128), returned(b, 128)];
            for deficit in 1..=64 {
                let numerator = deficit * a;
                let total = a + b;
                let twice_remainder = 2 * (numerator % total);
                for rotation in 0..2 {
                    let round_up =
                        twice_remainder > total || (twice_remainder == total && rotation == 0);
                    let expected = numerator / total + Pages::from(round_up);
                    assert_eq!(
                        second_round(deficit, &[16, 16], &bindings, rotation),
                        [expected, deficit - expected],
                        "yields {a}/{b}, deficit {deficit}, rotation {rotation}"
                    );
                }
            }
        }
    }
}

#[test]
fn saturation_redistributes_in_the_remaining_yield_ratio() {
    let mut bindings = [returned(1, 100), returned(2, 100), returned(3, 100)];
    assert_eq!(second_round(60, &[10; 3], &bindings, 0), [10, 20, 30]);
    // Give the first binding its last four pages. The other two should
    // divide the remaining 50 pages in the original 2:3 ratio.
    bindings[0] = returned(1, 4);
    assert_eq!(second_round(54, &[10; 3], &bindings, 0), [4, 20, 30]);
    assert_eq!(second_round(55, &[10; 3], &bindings, 0), [4, 20, 31]);
}

#[test]
fn shares_conserve_assignable_pages_and_respect_caps() {
    // Sixteen application work sets and one separate storage binding.
    for n in 1..=17 {
        for rotation in 0..n {
            for deficit in (0..=64).chain([1024, Pages::MAX]) {
                let shares: Vec<_> = (0..n)
                    .map(|i| {
                        let cap = [0, 1, 3, 16, 1024, Pages::MAX][(i + rotation) % 6];
                        let weight = [0, 1, 7, Pages::MAX][i % 4];
                        Share {
                            weight: weight.min(cap),
                            cap,
                        }
                    })
                    .collect();
                let targets = allocate(deficit, &shares, rotation);
                let mut capacity: Pages = 0;
                for (share, &target) in shares.iter().zip(&targets) {
                    assert!(target <= share.cap);
                    if share.weight == 0 {
                        assert_eq!(target, 0);
                    } else {
                        capacity = capacity.saturating_add(share.cap);
                    }
                }
                assert_eq!(targets.iter().sum::<Pages>(), deficit.min(capacity));
            }
        }
    }
}
