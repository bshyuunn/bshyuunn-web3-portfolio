# Coinbase EIP7702Proxy - Findings Report

# Table of contents
- ## Medium Risk Findings
    - ### [M-01. Missing Deadline Check in setImplementation Function](#M-01)

**Platform:** Cantina · **Rank:** 2 · **Payout:** $2,238

**Accepted results:** 1 Medium.

[Competition & leaderboard](https://cantina.xyz/competitions/b0a948cd-c861-4807-b36e-d680d82598bf) · [Official competition report](https://github.com/base/eip-7702-proxy/blob/main/audits/Cantina-Competition-April-2025.pdf)

This entry summarizes the publicly released competition report, which credits my submission. It is not a verbatim copy of my original individual submission.

<br>

# Medium Risk Findings

## <a id='M-01'></a>M-01. Missing Deadline Check in setImplementation Function

| Information | Details |
| --- | --- |
| Report ID | [Official report §3.1.2, pp. 5–8](https://github.com/base/eip-7702-proxy/blob/main/audits/Cantina-Competition-April-2025.pdf) |
| Severity | Medium |
| Researcher | bshyuunn (primary credited submitter) |
| Competition | Mar 20–25, 2025 |
| Target | `EIP7702Proxy.sol`, lines 79–90 (audited version) |
| Researchers reporting the same issue | 4 (3 other researchers) |
| Other credited researchers | Cheatc0d3, JesJupyter, DiligentWorker |

### Brief/Intro

An upgrade authorization signed by an externally owned account had no expiration. Consequently, an otherwise valid authorization could remain usable long after the signer intended it to expire.

### Vulnerability Details

The proxy authenticated implementation changes using a signed digest containing the upgrade parameters and nonce. The digest did not bind a timestamp-based validity limit, and the verification logic did not reject an old authorization solely because of its age.

### Impact

An outstanding signed authorization could be exercised unexpectedly later, including across chains when cross-chain replay was explicitly enabled and the applicable nonce and other validation conditions still held.

### Proof of Concept

The official report includes a Foundry regression test for a delayed authorization and its passing result against the audited version. Refer to the original report for the published test.

### Recommendation

Bind an expiry to the signed payload and enforce it during signature verification. An authorization should be rejected after its signed expiry, independently of its nonce validity.
