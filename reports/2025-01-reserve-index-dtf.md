# Reserve Index DTF - Findings Report

# Table of contents
- ## Medium Risk Findings
    - ### [M-01. Conflicting Trade Prevention Fails Due to an Uninitialized Trade End Time](#M-01)

**Platform:** Cantina · **Rank:** 6 · **Payout:** $53

**Accepted results:** 1 Medium.

[Competition & leaderboard](https://cantina.xyz/competitions/9dfca0bc-a7bf-482e-a3df-4eb861f55c4f) · [Official competition report](https://github.com/reserve-protocol/reserve-index-dtf/blob/0a60baf1c28b26997e8ba43b495808b1386ba832/audits/cantina/report-competition-reserve-jan2025.pdf)

This entry summarizes the publicly released competition report, which independently credits my finding. It is not a verbatim copy of my original individual submission.

<br>

# Medium Risk Findings

## <a id='M-01'></a>M-01. Conflicting Trade Prevention Fails Due to an Uninitialized Trade End Time

| Information | Details |
| --- | --- |
| Report ID | [Official report §3.1.2, p. 6](https://github.com/reserve-protocol/reserve-index-dtf/blob/0a60baf1c28b26997e8ba43b495808b1386ba832/audits/cantina/report-competition-reserve-jan2025.pdf) |
| Severity | Medium |
| Researcher | bshyuunn (also credited) |
| Competition | Jan 13–20, 2025 |
| Target | `Folio.sol`, lines 684–702 (audited version) |
| Researchers reporting the same issue | 23 (22 other researchers) |
| Primary credited submitter | phil |
| Other credited researchers | klaus, 0xlucky45, MiloTruck, heeze, ParthMandale, BZ, 0x37, gesha17, 3n0ch, Ragnarok, 0xNirix, TheDharkArtz, 0xDjango, qpzm, Dec3mber, Udo, curiousapple, mrMorningstar, willycode20, 0xTheBlackPanther, santiellena |

### Brief/Intro

The protocol's safeguard for overlapping auctions did not reliably track when a trade involving a given token would finish, allowing the intended exclusivity invariant to be violated.

### Vulnerability Details

In the audited implementation, `Folio._openTrade()` wrote the trade's ending timestamp to its per-token tracking mapping before that timestamp had been initialized. The mapping therefore failed to reflect the active trade's actual end, defeating its intended collision check.

### Impact

Overlapping trades could undermine Dutch-auction pricing, potentially causing assets to be exchanged at an unintended, already-decayed price.

### Recommendation

Calculate the actual end timestamp before recording either token's trade lock, and reuse that timestamp consistently in the trade state. Verify that an active trade blocks overlapping trades for both participating tokens.
