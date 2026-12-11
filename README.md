# Where do exploited bugs come from?

CMSC471 Assignment 3 by Emmanuel Adedeji, Ricky Chen, and Jonathan Solomon.

**Live demo:** https://jonsoloo.github.io/A3/

Since November 2021, CISA has kept a list of software bugs that attackers have actually used in real attacks, which is called the Known Exploited Vulnerabilities (KEV) catalog. For each bug on the list, defenders are told to patch it, one bug at a time. In this project we look at where these bugs come from, and we can see that most of them come from the same few kinds of mistakes, which MITRE calls flaw types (CWE). We follow each bug from its flaw type to the attack patterns (CAPEC) that flaw makes possible, and then to the attack stages in MITRE ATT&CK that those patterns are used in.

The page has three parts:

1. A dot chart where each dot is one exploited bug. You can use the slider or the Back and Next buttons to step through the story.
2. A flow chart that goes from flaw family, to flaw type, to attack pattern, to attack stage. If you click any block or colored band it'll light up the paths that go through it.
3. A what-if view where you pick a flaw family and a year to see how many of the later bugs would never have happened if that whole family was removed, instead of patching each bug one at a time.

## Data

All of the data is real and comes from public sources. None of it is AI generated or synthetic.

- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), which is where the exploited bugs and their flaw types come from.
- [MITRE CWE](https://cwe.mitre.org/), which gives us the names of each flaw type.
- [MITRE CAPEC](https://capec.mitre.org/), which links each flaw type to the attack patterns it makes possible.
- [MITRE ATT&CK](https://attack.mitre.org/), which gives us the attack techniques and the attack stages they belong to.

Our script `scripts/build_data.py` downloads all four sources and joins them together on their IDs, and then writes `data/kev_paths.csv`. Each row in the file is one path from a bug, to one of its flaw types, to one attack pattern, to one ATT&CK technique. This means that a bug with more than one flaw type or attack pattern shows up in more than one row. We grouped the flaw types into families ourselves, and any bug that doesn't have a flaw type in CISA's data is marked as Unknown.

The columns are `cve_id`, `vendor`, `product`, `vulnerability_name`, `date_added`, `ransomware`, `cwe_id`, `cwe_name`, `flaw_family`, `capec_id`, `capec_name`, `attack_id`, `attack_name` and `attack_tactics`, in which `attack_tactics` can have more than one stage separated by `;`.

## How to run it

The page loads its data with `d3.csv`, so it has to be served from a local server instead of being opened as a file. From the repo folder run:

```bash
python3 -m http.server 8000
```

Then open http://localhost:8000 in your browser.

If you want to download the newest data and rebuild the CSV, run:

```bash
python3 scripts/build_data.py
```

## Built with

[D3](https://d3js.org/), [d3-sankey](https://github.com/d3/d3-sankey) for the flow chart, [d3-simple-slider](https://github.com/johnwalley/d3-simple-slider) for the story slider, and [Bootstrap](https://getbootstrap.com/) for the page layout.
