# SDS Threat Intel

**TLP:CLEAR · Compiled by Eddie Espino, [Secure Data Solutions](https://www.sdsitgroup.com) · MIT licensed. Use it, share it, fork it.**

Published indicators from current attack campaigns, in the formats your tools already read: firewall lists, a MISP feed, STIX 2.1, Zeek intel, Suricata rules and KQL hunts. Every row has a public source, a confidence level and a clear answer to one question: is this safe to block, or only safe to look for?

**Scope: campaigns that are not ARTEX.** ARTEX, CyberStrikeAI and the other AI attack frameworks live in [artex-hunting-pack](https://github.com/SecureDataSolutions/artex-hunting-pack). The two repos use the same file format and the same build, so you can use both together.

## What's in here

| Path | What it is | Drop it into |
|---|---|---|
| `iocs.csv` | Every indicator with source, campaign, confidence, first/last seen and a block vs. hunt-only action | Anything. This is the source of truth |
| `feeds/edl_block_ipv4.txt` | Block-grade addresses and CIDR blocks, one per line | Palo Alto EDL, FortiGate External Threat Feed, Cisco FMC Security Intelligence |
| `feeds/edl_block_ipv4_ranges.txt` | Same list, with CIDR blocks written as first-last ranges | Check Point Custom Intelligence Feed |
| `feeds/edl_block_domains.txt` | Block-grade domains | DNS firewall / RPZ, proxy, URL EDL |
| `feeds/hunt_only_ipv4.txt` | **Do not block.** Shared VPN and datacenter addresses, and addresses whose role is not known | SIEM lookups |
| `feeds/sha256.txt` | Block-grade file hashes | EDR custom IOCs |
| `feeds/stix21_bundle.json` | STIX 2.1 indicators | TAXII server, Sentinel TI upload, OpenCTI |
| `feeds/sds_intel.dat` | Zeek Intel framework file | Zeek / Security Onion / Corelight |
| `misp/` | MISP feed: one event per source report | MISP, as a remote feed |
| `suricata/sds_ioc.rules` | Address, DNS and TLS SNI rules for block-grade rows. SIDs 9262001-9262999 | Suricata 7+ |
| `kql/` | IOC hunts for Defender XDR and Sentinel (ASIM) | Advanced Hunting, Sentinel |
| `build.py` | Makes every file above from `iocs.csv` | Edit the CSV, run this |

## MISP

In MISP: **Sync Actions > Feeds > Add Feed**, provider `Secure Data Solutions`, input source *Network*, source format *MISP Feed*, URL:

```
https://raw.githubusercontent.com/SecureDataSolutions/sds-threat-intel/main/misp/
```

`to_ids` is set only on block-grade rows, so an automated export from MISP does not block a hunt-only address.

## Block or hunt

A row is `block_and_hunt` only when the source ties it to the attack and nothing about it is in doubt. Everything else is `hunt_only`. The checks enforce this:

- `build.py` stops when a block row has a note that casts doubt on it: role not stated, historical, recheck ownership, legitimate use, not tied to the actor.
- The tests fail when a block row is on a MISP warninglist: CDNs, public DNS, cloud services, and shared VPN or datacenter ranges.
- Every row needs a named source with an `https://` link.

A hunt-only hit is a reason to look, not proof of compromise.

## Add an indicator

1. Add the row to `iocs.csv`.
2. Run `python3 build.py`.
3. Open a pull request with the CSV and the generated files. The tests rebuild everything and compare.

## Tests

| Check | What it proves |
|---|---|
| `tests/test_build.py` | The block rules hold, and the same input always gives the same files |
| `tests/validate.py` | Rows are well formed, no block row is on a warninglist, PyMISP loads every event, the STIX is valid |
| `tests/run_suricata.py` | Every generated rule fires on its own synthetic flow, and hunt-only addresses stay silent |
| `tests/run_zeek.sh` | Zeek loads the intel file with no errors |
| `tests/kql` | Microsoft's Kusto parser accepts the queries |

The test traffic is synthetic.
