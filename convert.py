# -*- coding: utf-8 -*-
"""Converts the current SigmaHQ rules for Wazuh 5.

Writes public/sigma-rules-wazuh5.zip, public/notes.md, assets/overview.svg and state.json. Nothing is sent to a Wazuh server.
"""
import hashlib, json, os, re, sys, tempfile, time, urllib.request, zipfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sigma_rules  # noqa: E402
import overview_image  # noqa: E402


def latest_commit():
    """Current commit of SigmaHQ, without downloading the repository"""
    request = urllib.request.Request("https://github.com/SigmaHQ/sigma/info/refs?service=git-upload-pack", headers={"User-Agent": "git/rule-converter"})
    with urllib.request.urlopen(request, timeout=60) as x: text = x.read(50 << 20).decode("utf-8", "replace")
    m = re.search(r"([0-9a-f]{40}) HEAD", text)
    if not m: raise ValueError("SigmaHQ: no current commit found")
    return m[1]


def read_state():
    path = os.path.join(HERE, "state.json")
    if not os.path.exists(path): return {}
    with open(path, encoding="utf-8") as f: return json.load(f)


def rules_hash(path):
    """Hash of the rules themselves, so a new README or date in the zip does not count as a change"""
    h = hashlib.sha256()
    with zipfile.ZipFile(path) as z:
        for name in sorted(x for x in z.namelist() if "/api/" in x): h.update(name.encode() + b"\0" + z.read(name) + b"\0")
    return h.hexdigest()


def last_change(old, rules):
    """Time of the last run that really changed a rule (UTC)"""
    return old["changed"] if old.get("rules") == rules and old.get("changed") else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def save_state(new):
    """Writes state.json when the numbers changed, but at least once a week: without commits GitHub switches off the schedule after 60 days."""
    path = os.path.join(HERE, "state.json"); old = read_state()
    week = time.strftime("%G-W%V", time.gmtime())
    if old.get("week") == week and all(old.get(k) == v for k, v in new.items()): return
    with open(path, "w", encoding="utf-8", newline="\n") as f: f.write(json.dumps(dict(new, week=week, saved=time.strftime("%Y-%m-%d", time.gmtime())), indent=1) + "\n")


def main():
    with tempfile.TemporaryDirectory(prefix="rmig") as tmp:
        with zipfile.ZipFile(os.path.join(HERE, "tools", "rmig-1.3.0.zip")) as x: x.extractall(tmp)
        sys.path.insert(0, tmp); commit = sys.argv[1] if len(sys.argv) > 1 else latest_commit()
        total, levels, windows = sigma_rules.run(commit, os.path.join(HERE, "public")); converted = sum(levels.values())
    rules = rules_hash(os.path.join(HERE, "public", "sigma-rules-wazuh5.zip")); changed = last_change(read_state(), rules)
    overview_image.draw(os.path.join(HERE, "assets", "overview.svg"), total, levels, windows, changed)
    print("SigmaHQ %s: %d rules checked, %d converted" % (commit[:7], total, converted))
    save_state(dict(commit=commit, checked=total, converted=converted, rules=rules, changed=changed))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.path.join(HERE, "public", "notes.md"), encoding="utf-8") as q, open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f: f.write("# Sigma rules for Wazuh 5\n\n" + q.read())


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8"); main()
