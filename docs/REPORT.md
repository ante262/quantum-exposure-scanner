# How much bitcoin is exposed to a quantum attacker? A full-history measurement

*Full scan at block 979,516 (10 December 2026), updated to block 980,239
(15 December 2026). Every number here can be reproduced with `qscan` and a
Bitcoin Core node; see [Reproduce](#reproduce).*

A large enough quantum computer running Shor's algorithm could derive a
private key from its public key. Coins are at risk once their public key is
on chain: either the output type shows it (P2PK, bare multisig, Taproot), or
the coins sit on a hashed address (P2PKH, P2WPKH, P2SH, P2WSH) whose key or
script was already revealed by an earlier spend, which is what address reuse
does.

## Summary

| | 10 Dec 2026 | Share | 15 Dec 2026 | Share |
|---|---:|---:|---:|---:|
| Exposed by output type (P2PK, Taproot, bare multisig) | 1,880,500 | 9.3% | 1,864,426 | 9.3% |
| Exposed by address reuse | 4,925,881 | 24.5% | 4,466,931 | 22.2% |
| **Exposed in total** | **6,806,381** | **33.8%** | **6,331,357** | **31.5%** |
| Hashed, key never revealed | 13,314,261 | 66.2% | 13,791,545 | 68.5% |
| Unclassified (non-standard scripts) | 2,618 | 0.01% | 2,618 | 0.01% |
| Supply | 20,123,260 | | 20,125,520 | |

All amounts are in BTC.

Findings:

1. **Nearly a third of all bitcoin is exposed.** Address reuse accounts for
   71% of the exposed coins. Old P2PK coins, most of them from 2009–2010 and
   often discussed as "Satoshi's coins", are about 1.7 M BTC of the 6.3 M.
2. **Exposure grew for years, then fell sharply in December 2026.** The
   exposed stock rose every year from 2021: from 5.4 M BTC at the end of 2020
   to 6.9 M at the end of 2025 and 7.4 M at the end of November 2026. In the
   first half of December it fell by about 833,000 BTC, the largest monthly
   drop in the chain's history. That turned 2026 from growth into a net
   decline of about 369,000 BTC.
3. **Exposure is created by active wallets.** On 10 December almost half of
   the exposed coins (3.3 M BTC) sat in outputs created since June 2025
   (block 900,000). Most of the risk comes from wallets that keep reusing
   addresses, not from coins that have been dormant for years.
4. **A few large holders can change the total quickly.** On 6 December about
   235,000 BTC left a single, heavily reused P2SH address for fresh P2WPKH
   addresses, one day after Binance announced that it would move its cold
   wallet funds to fresh addresses. Between 10 and 15 December, 135
   transactions account for nearly all of a further 475,000 BTC.

![Quantum-exposed bitcoin, end of each month](exposed-stock.svg)

## Year by year

Each bar is the net change of the exposed stock in a year: coins that became
exposed (sent to an exposed output type, sent to an already revealed address,
or left on an address whose key a spend revealed) minus exposed coins that
were spent. A spend counts as leaving the exposed stock even when the change
goes back to an exposed address; that change comes back in as a new exposed
output.

![Net change in quantum-exposed bitcoin per year](net-per-year.svg)

Four years show a net move out of exposure: 2011 (−35,000 BTC), 2017
(−114,000 BTC), 2020 (−621,000 BTC) and 2026 so far (−369,000 BTC). 2020 is
the largest. This report does not explain it yet. Those blocks are no longer
on our pruned node; running `qscan audit` over 2020 is the obvious next step.

Gross flows are much larger than the net change. In 2026 alone, exposed
outputs worth 269 M BTC were spent, and almost as much came back in. Gross
volume sent to exposed output types, mostly Taproot, rose from 4.1 M BTC in
2023 to 47 M BTC in 2026.

The month-by-month table is in [`data/monthly-flows.csv`](data/monthly-flows.csv).

## Case study: 6 December 2026

The flow table showed the exposed stock falling by 371,000 BTC in the first
ten days of December. To check whether this was real, `qscan audit` replayed
blocks 974,097–979,516 and listed the transactions behind it. The audit
reproduces the drop independently (−358,000 BTC). It is a lower bound,
because only keys revealed since block 974,097 count as revealed. Most of the
drop falls on a single day:

![Net change in quantum-exposed bitcoin per day, December 2026](december-2026.svg)

Between 14:19 and 17:30 UTC on 6 December, the P2SH address
`34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo` spent 116 outputs of exactly 2,000 BTC,
plus 10 smaller ones, in six transactions. Each transaction paid everything
to one new P2WPKH address. Block explorers commonly label this address as an
exchange cold wallet. The day before, Binance had
[announced](https://www.binance.com/en/support/announcement/detail/b22b2ee7892c40daa7033f7c9298955a)
that it would move its cold wallets, "consolidating assets in batches into new
addresses whose public keys have never appeared on-chain".
The chain alone does not tell us who owns the address. The largest of these
transactions:

| Transaction | Block | BTC | Inputs → outputs |
|---|---:|---:|---|
| `6d40173f2afdd9c4589b98056d03b0d745383a88e93dea34f949ed76316d102b` | 979,024 | 66,000 | 33 → 1 |
| `23885b8052e36b5cec7f54641fb3db86e46b49a4097b520d9c76d0967c937f19` | 979,034 | 44,000 | 22 → 1 |
| `8de34e2737484f51ea4fbf1ecb6fd32b9688d06adb3c998e106f2c4583cbb664` | 979,022 | 44,000 | 22 → 1 |
| `a6f8475266f798d0ed7bcf8d8c2045c2a9e53c47c35ac03a188a05f0cc8bb70c` | 979,023 | 40,000 | 20 → 1 |
| `d08aad8d7aec8d6d5535fdd79e3c5f7dc77f95635b23a0e63abd6b217be8dda2` | 979,022 | 38,000 | 19 → 1 |

The new addresses are safe only until they spend. Once they spend and are
reused, they are exposed again. The full audit output is in
[`december-2026-audit.txt`](december-2026-audit.txt).

## After the scan: 10–15 December 2026

`qscan update` then read the next 723 blocks. Exposure fell by another
475,000 BTC, to 6.33 M. Transactions that each moved at least 1,000 BTC out of
exposure, 135 of them, add up to 474,800 BTC. The four largest:

| Transaction | Block | BTC out of exposure |
|---|---:|---:|
| `f8b323f31a10b8023ea392eb489716bcbcdd9d7c039aa45299373a237a3f5142` | 979,789 | 52,951 |
| `b768c460112c9f19ecab07844b5c649f7ccdb2ec4f3a2589cfaa863cc3539dd0` | 979,677 | 39,196 |
| `35a77ed18835a4b81dfcf46874a001df50553cb65e7b032bc7968faa93cac969` | 979,789 | 32,951 |
| `c7cb16859b95b1019c86edff02332013919792bb28719b706e2c2976d3107e47` | 979,677 | 29,751 |

Many of the others are round amounts of 8,000 or 10,000 BTC in blocks 979,517
and 979,518, right after the full scan's snapshot. We have not looked into
who owns these coins.

## Comparison with other estimates

| Source | Date of data | Exposed BTC | By output type | By reuse |
|---|---|---:|---:|---:|
| This report | block 980,239, 15 Dec 2026 | 6.33 M (31.5%) | 1.86 M | 4.47 M |
| [Glassnode](https://quantum.glassnode.com/) | 13 Dec 2026 | 6.35 M (31.6%) | 1.86 M | 4.49 M |
| [Project Eleven](https://report.projecteleven.com/section-2/elliptic-curve-digital-signatures) | block 936,882, Feb 2026 | 6.91 M (about 33%) | 1.92 M | 4.99 M |
| CoinShares | Feb 2026 | 1.6 M (8%) | mostly P2PK | not counted |

The Project Eleven and CoinShares figures are as summarised by
[Cointribune](https://www.cointribune.com/en/quantum-risk-8-to-35-of-bitcoin-exposed/),
which also notes that the widely quoted figures from ARK Invest (about 35%)
and from Coinbase's advisory board (about 7 M BTC) build on Project Eleven's
data.

- **Glassnode** is within 0.02 M BTC of our figure, two days apart. An earlier
  version of this report compared its 13 December figure with ours from 10
  December and put the 0.44 M gap in reuse down to method. Most of it was
  coins moving in those days.
- **Project Eleven's** figure is from February, before the December moves.
- **CoinShares** leaves reuse out and treats it as a temporary risk.
- **Trend.** Glassnode reports a decline of 0.38 M BTC over the year to 13
  December. Our flows give a decline of 0.37 M for 2026.
- **What this report adds.** The code and data are open, so the figures can
  be checked block by block on any node. The flows reach back month by month
  to 2009, and single migrations can be traced to their transactions.

## Method

**Phase 1, snapshot.** `bitcoin-cli dumptxoutset` writes the UTXO set at one
block, here 979,516. `qscan utxo` classifies each of the 161.5 M outputs by
script type. This gives the "exposed by output type" figure exactly.

**Phase 2, history.** `qscan reuse` reads every block since 2009, together
with the outputs each block spends, from a node that downloads the chain
again (`-reindex`). It records every key and script the chain reveals:
- the scripts of spent hashed outputs;
- public keys in signatures, redeem scripts and witnesses;
- keys in P2PK and multisig outputs.

A key seen anywhere also exposes the P2PKH and P2WPKH addresses of that key.
At the end, a snapshot output counts as exposed by reuse if its hash was
revealed at any point before the snapshot. Every block's merkle root is
checked, and its spent outputs must line up with its inputs one for one, so
corrupted or mismatched data stops the scan.

**Month-by-month replay.** The same pass keeps the exposed stock up to date
at every transaction:
- balances on never-revealed scripts are kept in an exact table, and move
  into the stock when the script is revealed;
- revealed scripts are kept in a Bloom filter.

**Consistency check.** The replay and the snapshot are computed
independently, so they should agree at the end:

| | BTC |
|---|---:|
| Exposed in the snapshot (exact) | 6,806,381 |
| Exposed at the end of the replay | 6,991,975 (+2.7%) |
| Accounting anomalies (spends that did not match the bookkeeping) | 0 |
| Bloom filter false positive rate at the end | 2.45% |

The gap is what the filter's false positives predict. A false positive marks
a new output as paying to an already revealed address. Monthly flows
therefore overstate inflows slightly, by about 2.7% of the stock at the end
and less earlier. The snapshot figures in the summary are not affected. A
larger filter (`--bloom-mb 4096`) would shrink the gap roughly tenfold.

**Updates.** `qscan checkpoint` combines the finished scan with the snapshot
into a ledger that holds the exact balance of every never-revealed script.
This removes the 2.7% error from the stock. `qscan update` then applies only
new blocks. At block 980,245 the ledger was compared with a fresh UTXO
snapshot: supply, coins exposed by type, hashed coins and other scripts all
matched to the satoshi. A snapshot cannot check how hashed coins split into
reused and never revealed. There, the filter takes 2.54% of brand-new
addresses for reused ones, and the figures for 15 December are already
corrected for that by an estimated 13,000 BTC.

**Limitations.**
- Hashes are compared by their first 8 bytes. False matches are expected
  well below one in the whole scan.
- A key revealed off chain (for example to a wallet provider or in a
  signed message) is not seen.
- Non-standard scripts are left unclassified (0.01% of supply).
- Taproot script-path keys, and keys reused across script types other than
  P2PK/multisig to P2PKH/P2WPKH, are not tracked. Both make the reuse figure
  a slight undercount.
- The audit of 6 December uses only a five-week window of revealed keys, so
  it understates outflows from addresses that were last used before November.

## Reproduce

Needs Bitcoin Core 30+ with `rest=1`, about 12 GB of RAM for phase 2, and
about 60 GB of disk with a pruned node (`prune=1`).

```bash
bitcoin-cli -rpcclienttimeout=0 dumptxoutset ~/utxo.dat latest
qscan utxo ~/utxo.dat --json utxo.json            # phase 1, under a minute
bitcoind -daemon -reindex                         # phase 2: download the chain again
qscan reuse ~/utxo.dat --bloom-mb 2048 --json reuse.json
qscan checkpoint ~/utxo.dat                      # once, makes later updates quick
qscan update --json ledger.json                   # new blocks only
qscan audit 978256 979516 --warmup-from 974097    # a period's largest moves
scripts/charts.py reuse.json ledger.json docs/december-2026-audit.txt docs
```

Phase 2 took about two days on a laptop, with breaks. The node's download
and validation set the pace; the scanner itself handles 30–50 blocks per
second.

## Data

- [`data/monthly-flows.csv`](data/monthly-flows.csv): flows and the exposed
  stock per month, 2009-01 to 2026-12 (to 15 December). The stock is the
  replayed one throughout, so it is up to 2.7% too high.
- [`data/summary.json`](data/summary.json): totals on 10 December by exposure, by
  script type and by creation height, plus the consistency check.
- [`data/updates.csv`](data/updates.csv): exact totals at each update.
- [`data/december-2026-daily.csv`](data/december-2026-daily.csv): the
  December audit per day.
