"""Build data/kev_paths.csv: every exploited vulnerability traced to its flaw type, attack patterns and ATT&CK techniques."""

import csv
import io
import json
import re
import urllib.request
import zipfile
from pathlib import Path

KEV_URL = "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv"
CWE_URL = "https://cwe.mitre.org/data/csv/1000.csv.zip"
CAPEC_URL = "https://capec.mitre.org/data/csv/1000.csv.zip"
ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
OUTPUT = Path(__file__).resolve().parent.parent / "data" / "kev_paths.csv"

FAMILIES = {
    "Memory safety": {"119", "120", "121", "122", "125", "190", "415", "416", "476", "787", "843"},
    "Injection": {"74", "77", "78", "79", "89", "94", "95", "917"},
    "Input validation": {"20"},
    "File and path handling": {"22", "23", "59", "73", "434"},
    "Authentication and access control": {"255", "264", "269", "284", "287", "288", "290", "306", "798", "862", "863"},
    "Deserialization": {"502"},
}
FAMILY_OF = {cwe: family for family, cwes in FAMILIES.items() for cwe in cwes}

# Matches each "CWE-416" in a KEV cell such as "CWE-416, CWE-787" and captures the number "416".
KEV_CWE = re.compile(r"CWE-(\d+)")
# Matches each bare number in a CAPEC weakness cell such as "::276::285::434::".
CAPEC_CWE = re.compile(r"\d+")
# Captures ("1574.010", "Hijack Execution Flow: ...") from "::TAXONOMY NAME:ATTACK:ENTRY ID:1574.010:ENTRY NAME:Hijack Execution Flow: ...::".
# Names can contain colons, so the name runs lazily up to the next "::" or the end of the cell.
CAPEC_ATTACK_MAPPING = re.compile(r"TAXONOMY NAME:ATTACK:ENTRY ID:([^:]+):ENTRY NAME:(.*?)(?=::|$)")

COLUMNS = [
    "cve_id", "vendor", "product", "vulnerability_name", "date_added", "ransomware",
    "cwe_id", "cwe_name", "flaw_family",
    "capec_id", "capec_name", "attack_id", "attack_name", "attack_tactics",
]


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "kev-paths-builder"})
    with urllib.request.urlopen(request) as response:
        return response.read()


def read_csv(data):
    return list(csv.DictReader(io.StringIO(data.decode("utf-8", errors="replace"))))


def read_zipped_csv(url):
    with zipfile.ZipFile(io.BytesIO(fetch(url))) as archive:
        return read_csv(archive.read(archive.namelist()[0]))


def load_cwe_names():
    return {row["CWE-ID"]: row["Name"] for row in read_zipped_csv(CWE_URL)}


def load_capec():
    """Return CAPEC attack patterns grouped by the CWE number each pattern exploits."""
    patterns_by_cwe = {}
    for row in read_zipped_csv(CAPEC_URL):
        if row["Status"] == "Obsolete":
            continue
        pattern = {
            "capec_id": row["'ID"],
            "capec_name": row["Name"],
            "attack": CAPEC_ATTACK_MAPPING.findall(row["Taxonomy Mappings"]) or [("", "")],
        }
        for cwe in CAPEC_CWE.findall(row["Related Weaknesses"]):
            patterns_by_cwe.setdefault(cwe, []).append(pattern)
    return patterns_by_cwe


def attack_id_of(stix_object):
    for reference in stix_object.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            return reference.get("external_id")
    return None


def load_tactics_by_technique():
    """Return each ATT&CK technique ID, such as "T1574.010", mapped to its attack stage names."""
    objects = json.loads(fetch(ATTACK_URL))["objects"]
    live = [o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    tactic_names = {o["x_mitre_shortname"]: o["name"] for o in live if o["type"] == "x-mitre-tactic"}
    tactics_by_technique = {}
    for technique in (o for o in live if o["type"] == "attack-pattern"):
        phases = technique.get("kill_chain_phases", [])
        tactics_by_technique[attack_id_of(technique)] = [
            tactic_names[p["phase_name"]] for p in phases if p["phase_name"] in tactic_names
        ]
    return tactics_by_technique


def tactics_for(technique_id, tactics_by_technique):
    """Return the stages for a technique, falling back to its parent ("T1574" for "T1574.010")."""
    parent_id = technique_id.split(".")[0]
    return tactics_by_technique.get(technique_id) or tactics_by_technique.get(parent_id, [])


def paths_for(vuln, cwe_names, patterns_by_cwe, tactics_by_technique):
    """Yield one output row per bug, flaw type, attack pattern and technique combination.

    A bug with no known flaw type or attack pattern still yields one row, with those fields blank.
    """
    base = {
        "cve_id": vuln["cveID"],
        "vendor": vuln["vendorProject"],
        "product": vuln["product"],
        "vulnerability_name": vuln["vulnerabilityName"],
        "date_added": vuln["dateAdded"],
        "ransomware": vuln["knownRansomwareCampaignUse"],
    }
    cwes = KEV_CWE.findall(vuln["cwes"]) or [""]
    for cwe in cwes:
        flaw = {
            "cwe_id": f"CWE-{cwe}" if cwe else "",
            "cwe_name": cwe_names.get(cwe, ""),
            "flaw_family": FAMILY_OF.get(cwe, "Other" if cwe else "Unknown"),
        }
        for pattern in patterns_by_cwe.get(cwe, [None]):
            if pattern is None:
                yield {**base, **flaw}
                continue
            for attack_id, attack_name in pattern["attack"]:
                technique_id = f"T{attack_id}" if attack_id else ""
                yield {
                    **base, **flaw,
                    "capec_id": f"CAPEC-{pattern['capec_id']}",
                    "capec_name": pattern["capec_name"],
                    "attack_id": technique_id,
                    "attack_name": attack_name,
                    "attack_tactics": ";".join(tactics_for(technique_id, tactics_by_technique)),
                }


def main():
    kev = read_csv(fetch(KEV_URL))
    cwe_names = load_cwe_names()
    patterns_by_cwe = load_capec()
    tactics_by_technique = load_tactics_by_technique()
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with OUTPUT.open("w", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=COLUMNS, restval="")
        writer.writeheader()
        for vuln in kev:
            for path in paths_for(vuln, cwe_names, patterns_by_cwe, tactics_by_technique):
                writer.writerow(path)
                count += 1
    print(f"{len(kev)} vulnerabilities -> {count} paths -> {OUTPUT}")


if __name__ == "__main__":
    main()
