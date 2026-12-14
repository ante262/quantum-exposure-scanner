# How much bitcoin is exposed to a quantum attacker? A full-history measurement

*Snapshot at block 979,516 (10 December 2026). Every number here can be
reproduced with `qscan` and a Bitcoin Core node; see [Reproduce](#reproduce).*

A large enough quantum computer running Shor's algorithm could derive a
private key from its public key. Coins are at risk once their public key is
on chain: either the output type shows it (P2PK, bare multisig, Taproot), or
the coins sit on a hashed address (P2PKH, P2WPKH, P2SH, P2WSH) whose key or
script was already revealed by an earlier spend, which is what address reuse
does.

## Summary

| | BTC | Share of supply |
|---|---:|---:|
| Exposed by output type (P2PK, Taproot, bare multisig) | 1,880,500 | 9.3% |
| Exposed by address reuse | 4,925,881 | 24.5% |
| **Exposed in total** | **6,806,381** | **33.8%** |
| Hashed, key never revealed | 13,314,261 | 66.2% |
| Unclassified (non-standard scripts) | 2,618 | 0.01% |
| Supply at block 979,516 | 20,123,260 | |

Findings:

1. **A third of all bitcoin is exposed today.** Address reuse accounts for
   72% of the exposed coins. Old P2PK coins from 2009–2010, often discussed as
   "Satoshi's coins", are about 1.7 M BTC of the 6.8 M.
2. **Exposure grew for years, until December 2026.** The exposed stock rose
   every year from 2021: from 5.4 M BTC at the end of 2020 to 6.4 M at the
   end of 2024, 6.9 M at the end of 2025 and 7.4 M at the end of November
   2026. In the first days of December a single migration removed most of
   that year's growth, leaving 2026 about flat (+93,000 BTC, within the
   replay's error).
3. **Exposure is created by active wallets.** Almost half of the exposed coins
   (3.3 M BTC) sit in outputs created since June 2025 (block 900,000). The
   risk comes mostly from wallets that keep reusing addresses, not from coins
   that have been dormant for years.
4. **Large migrations do happen, and they show.** On 6 December 2026 about
   235,000 BTC left a single, heavily reused P2SH address for fresh P2WPKH
   addresses, one day after Binance announced that it would move its cold
   wallet funds to fresh addresses. It is the largest one-day move to safety
   in the period we audited (below).

![Quantum-exposed bitcoin, end of each month](exposed-stock.svg)

## Year by year

Each bar is the net change of the exposed stock in a year: coins that became
exposed (sent to an exposed output type, sent to an already revealed address,
or left on an address whose key a spend revealed) minus exposed coins that
were spent. A spend counts as leaving the exposed stock even when the change
goes back to an exposed address; that change comes back in as a new exposed
output.

![Net change in quantum-exposed bitcoin per year](net-per-year.svg)

Only three years show a net move out of exposure: 2011 (−35,000 BTC), 2017
(−114,000 BTC) and 2020 (−621,000 BTC). 2020 is the largest such year in the
chain's history, nearly twice the drop of early December 2026. This report
does not explain it yet. Those blocks are no longer on our pruned node;
running `qscan audit` over 2020 is the obvious next step.

Gross flows are much larger than the net change. In 2026 alone, exposed
outputs worth 265 M BTC were spent, and almost as much came back in. Gross
volume sent to exposed output types, mostly Taproot, rose from 4.1 M BTC in
2023 to 46 M BTC in 2026.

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
exchange cold wallet. The day before, Binance had announced that it would
move cold wallet funds "in batches to fresh addresses with unexposed public
keys"
([Quantum Computing Report](https://quantumcomputingreport.com/binance-commits-10-million-to-post-quantum-blockchain-security-program-and-cold-wallet-migration/)).
The chain alone does not tell us who owns the address. The largest of these
transactions:

| Transaction | Block | BTC | Inputs → outputs |
|---|---:|---:|---|
| `6d40173f2afdd9c4589b98056d03b0d745383a88e93dea34f949ed76316d102b` | 979,024 | 66,000 | 33 → 1 |
| `23885b8052e36b5cec7f54641fb3db86e46b49a4097b520d9c76d0967c937f19` | 979,034 | 44,000 | 22 → 1 |
| `a6f8475266f798d0ed7bcf8d8c2045c2a9e53c47c35ac03a188a05f0cc8bb70c` | 979,023 | 40,000 | 20 → 1 |
| `d08aad8d7aec8d6d5535fdd79e3c5f7dc77f95635b23a0e63abd6b217be8dda2` | 979,022 | 38,000 | 19 → 1 |

The new addresses are safe only until they spend. Once they spend and are
reused, they are exposed again. The full audit output is in
[`december-2026-audit.txt`](december-2026-audit.txt).

## Comparison with other estimates

| Source | Date of data | Exposed BTC | By output type | By reuse |
|---|---|---:|---:|---:|
| This report | block 979,516, 10 Dec 2026 | 6.81 M (33.8%) | 1.88 M | 4.93 M |
| [Glassnode](https://quantum.glassnode.com/) | 13 Dec 2026 | 6.35 M (31.6%) | 1.86 M | 4.49 M |
| [Project Eleven](https://report.projecteleven.com/section-2/elliptic-curve-digital-signatures) | block 936,882, Feb 2026 | 6.91 M (about 33%) | 1.92 M | 4.99 M |
| CoinShares | Feb 2026 | 1.6 M (8%) | mostly P2PK | not counted |

The Project Eleven and CoinShares figures are as summarised by
[Cointribune](https://www.cointribune.com/en/quantum-risk-8-to-35-of-bitcoin-exposed/),
which also notes that the widely quoted figures from ARK Invest (about 35%)
and from Coinbase's advisory board (about 7 M BTC) build on Project Eleven's
data.

- **Exposed by output type** agrees within about 3% across all sources that
  count it.
- **Reuse** is where estimates differ. CoinShares leaves it out and treats it
  as a temporary risk. Our figure is close to Project Eleven's and 0.44 M
  above Glassnode's. A likely cause is that we also count P2SH and P2WSH
  scripts revealed by earlier spends, and keys revealed inside multisig
  spends. Glassnode's page does not say whether it counts these.
- **Trend.** Glassnode reports a decline from 6.73 M BTC a year earlier. Our
  replay shows growth through November 2026 and the December migration
  taking most of it back, leaving the year about flat. The two disagree on the
  direction of the year's change. Our replay carries the error described
  below, and the methods differ, so this is still open.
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
qscan audit 978256 979516 --warmup-from 974097    # a period's largest moves
scripts/charts.py reuse.json docs/december-2026-audit.txt docs
```

Phase 2 took about two days on a laptop, with breaks. The node's download
and validation set the pace; the scanner itself handles 30–50 blocks per
second.

## Data

- [`data/monthly-flows.csv`](data/monthly-flows.csv): flows and the exposed
  stock per month, 2009-01 to 2026-12.
- [`data/summary.json`](data/summary.json): snapshot totals by exposure, by
  script type and by creation height, plus the consistency check.
- [`data/december-2026-daily.csv`](data/december-2026-daily.csv): the
  December audit per day.
