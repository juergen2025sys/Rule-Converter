# -*- coding: utf-8 -*-
"""Reads the driver lists of LOLDrivers and turns them into Wazuh 5 rules.

One list is too large for a single Wazuh 5 rule, so the hashes are spread over several rules by their first digit.
Only SHA256 is used, otherwise one driver would cause up to three alerts. The lists by file name are not used, because harmless drivers can have the same name.
"""
import re, urllib.request, uuid

import sigma_rules

REPO = "magicsword-io/LOLDrivers"; MB = 1 << 20
LISTS = [("driver_load_win_vuln_drivers.yml", "Vulnerable Driver Load", 8, 1000, "Detects loading of known vulnerable drivers, which attackers bring along to get kernel rights."),
         ("driver_load_win_mal_drivers.yml", "Malicious Driver Load", 2, 200, "Detects loading of known malicious drivers.")]
LICENSE = "Apache License 2.0: https://github.com/magicsword-io/LOLDrivers/blob/main/LICENSE"


def read_list(commit, name):
    """SHA256 hashes of one list"""
    import yaml
    request = urllib.request.Request("https://raw.githubusercontent.com/%s/%s/detections/sigma/%s" % (REPO, commit, name), headers={"User-Agent": "rule-converter"})
    with urllib.request.urlopen(request, timeout=60) as x: data = x.read(5 * MB + 1)
    if len(data) > 5 * MB: raise ValueError("LOLDrivers: %s is larger than expected" % name)
    y = yaml.safe_load(data); values = y["detection"]["selection"]["Hashes|contains"]
    if y["detection"].get("condition") != "selection" or y["logsource"] != {"product": "windows", "category": "driver_load"}: raise ValueError("LOLDrivers: %s looks different than expected" % name)
    return y, sorted({m[1].upper() for m in (re.fullmatch(r"SHA256=([0-9a-f]{64})", str(v), re.I) for v in values) if m})


def rules(commit):
    """-> converted rules, in the same form as sigma_rules.convert"""
    out = []
    for name, title, parts, least, text in LISTS:
        y, hashes = read_list(commit, name)
        if len(hashes) < least: raise ValueError("LOLDrivers: %s has only %d hashes" % (name, len(hashes)))
        for i in range(parts):
            part = ["SHA256=" + h for h in hashes if int(h[0], 16) * parts // 16 == i]
            rule = {"id": str(uuid.uuid5(uuid.NAMESPACE_URL, "loldrivers:%s:%d/%d" % (name, i + 1, parts))), "title": "%s - LOLDrivers List %d of %d" % (title, i + 1, parts), "level": "high", "status": "experimental", "author": "LOLDrivers", "date": str(y.get("date")),
                    "description": text + " Compares the SHA256 hash, so Sysmon has to record SHA256.", "references": ["https://www.loldrivers.io/"], "tags": ["attack.persistence", "attack.privilege-escalation", "attack.t1543.003", "attack.t1068"],
                    "logsource": y["logsource"], "detection": {"selection": {"Hashes|contains": part}, "condition": "selection"}}
            out.append(sigma_rules.convert(name, rule, "https://github.com/%s/blob/main/detections/sigma/%s" % (REPO, name), LICENSE))
    return out