"""Download the official sanctions lists Touchstone screens against, and record where each came from.

    python bench/fetch_lists.py          # writes results/truth/{ofac_*,un,uk,eu}* and results/truth/lists_meta.json
    python site/build.py                # rebuilds the indexes the miner and the free API read

Sources (all free, published by the authority itself):
  OFAC  US Treasury SDN list, aliases and the consolidated (non-SDN) list
  UN    UN Security Council Consolidated List
  UK    UK Sanctions List (FCDO), which replaced OFSI's Consolidated List in January 2026
  EU    EU Financial Sanctions Files (consolidated list), public download token
The scheduled GitHub workflow runs this daily, so a stale list shows up as a dated snapshot, not a silent miss.
"""
import datetime
import hashlib
import json
import os
import re
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "truth")
OFAC = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/"
SOURCES = {
    "ofac_sdn.xml": OFAC + "SDN.XML",
    "ofac_sdn.csv": OFAC + "SDN.CSV",
    "ofac_alt.csv": OFAC + "ALT.CSV",
    "ofac_cons.csv": OFAC + "CONS_PRIM.CSV",
    "un.xml": "https://scsanctions.un.org/resources/xml/en/consolidated.xml",
    "uk.xml": "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.xml",
    "eu.xml": "https://webgate.ec.europa.eu/fsd/fsf/public/files/xmlFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw",
}
# Where each file says when its publisher generated it.
GENERATED = {
    "un.xml": re.compile(rb'dateGenerated="(\d{4}-\d{2}-\d{2})'),
    "uk.xml": re.compile(rb"<DateGenerated>(\d{2})/(\d{2})/(\d{4})</DateGenerated>"),
    "eu.xml": re.compile(rb'generationDate="(\d{4}-\d{2}-\d{2})'),
    "ofac_sdn.xml": re.compile(rb"<Publish_Date>(\d{2})/(\d{2})/(\d{4})</Publish_Date>"),
}


def generated(fn, data):
    rx = GENERATED.get(fn)
    m = rx.search(data[:4000]) if rx else None
    if not m:
        return None
    g = [x.decode() for x in m.groups()]
    if len(g) == 1:
        return g[0]
    if fn == "uk.xml":  # dd/mm/yyyy
        return f"{g[2]}-{g[1]}-{g[0]}"
    return f"{g[2]}-{g[0]}-{g[1]}"  # OFAC: mm/dd/yyyy


def main(only=None):
    os.makedirs(OUT, exist_ok=True)
    meta_path = os.path.join(OUT, "lists_meta.json")
    meta = json.load(open(meta_path)) if os.path.exists(meta_path) else {}
    failed = []
    for fn, url in SOURCES.items():
        if only and fn not in only:
            continue
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "touchstone-lists/1.0"})
            data = urllib.request.urlopen(req, timeout=120).read()
        except OSError as e:
            failed.append(f"{fn}: {e}")
            continue
        if len(data) < 10_000:  # an error page, not a list: keep the last good copy
            failed.append(f"{fn}: only {len(data)} bytes")
            continue
        open(os.path.join(OUT, fn), "wb").write(data)
        meta[fn] = {"url": url, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                    "fetched_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "published": generated(fn, data)}
        print(f"{fn}: {len(data):,} bytes, published {meta[fn]['published']}")
    json.dump(meta, open(meta_path, "w"), indent=1, sort_keys=True)
    for f in failed:
        print("FAILED", f, file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(set(sys.argv[1:]) or None))
