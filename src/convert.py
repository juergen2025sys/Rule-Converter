# -*- coding: utf-8 -*-
"""Converts the current SigmaHQ rules and the LOLDrivers lists for Wazuh 5.

Writes public/sigma-rules-wazuh5.zip, public/notes.md, assets/overview.svg and data/state.json. Nothing is sent to a Wazuh server.
"""
import hashlib, io, json, os, re, sys, tempfile, time, urllib.request, zipfile

sys.dont_write_bytecode = True
SRC = os.path.dirname(os.path.abspath(__file__)); HERE = os.path.dirname(SRC)      # HERE: main folder of the repository
sys.path.insert(0, SRC)
import loldrivers  # noqa: E402
import sigma_rules  # noqa: E402
import overview_image  # noqa: E402

sigma_rules.MORE_FIELDS = True


def latest_commit(repo):
    """Current commit of a repository, without downloading it"""
    request = urllib.request.Request("https://github.com/%s/info/refs?service=git-upload-pack" % repo, headers={"User-Agent": "git/rule-converter"})
    with urllib.request.urlopen(request, timeout=60) as x: text = x.read(50 << 20).decode("utf-8", "replace")
    m = re.search(r"([0-9a-f]{40}) HEAD", text)
    if not m: raise ValueError("%s: no current commit found" % repo)
    return m[1]


def read_state():
    path = os.path.join(HERE, "data", "state.json")
    if not os.path.exists(path): return {}
    with open(path, encoding="utf-8") as f: return json.load(f)


PUBLISHED = "https://github.com/%s/releases/download/sigma-rules/sigma-rules-wazuh5.zip" % (os.environ.get("GITHUB_REPOSITORY") or "juergen2025sys/Rule-Converter")


def rules_in(source):
    """{Sigma ID: (title, content)}"""
    out = {}
    with zipfile.ZipFile(source) as z:
        for name in z.namelist():
            if "/api/" in name and name.endswith(".json"):
                raw = z.read(name); rule = json.loads(raw); out[next(t for t in rule["tags"] if t.startswith("sigma."))] = (rule["metadata"]["title"], raw)
    return out


def what_changed(old, new):
    """Short text for the picture: the title if it is a single rule, otherwise the numbers"""
    groups = [("new", [k for k in new if k not in old]), ("changed", [k for k in new if k in old and new[k][1] != old[k][1]]), ("removed", [k for k in old if k not in new])]
    groups = [(name, keys) for name, keys in groups if keys]
    if sum(len(keys) for _, keys in groups) == 1:
        name, (key,) = groups[0]; title = re.sub(r"[^\w .,()/-]+", " ", (new.get(key) or old[key])[0]).strip()
        return "%s: %s" % (name.capitalize(), title if len(title) <= 60 else title[:57].rstrip() + "...")
    return ", ".join("%s %s" % (format(len(keys), ","), name) for name, keys in groups)


def published_rules():
    """Rules of the current download, or None if it cannot be read"""
    try:
        with urllib.request.urlopen(urllib.request.Request(PUBLISHED, headers={"User-Agent": "rule-converter"}), timeout=60) as x: return rules_in(io.BytesIO(x.read(50 << 20)))
    except (OSError, ValueError, KeyError, StopIteration, zipfile.BadZipFile) as e: print("The current download could not be compared:", type(e).__name__)


def rules_hash(path):
    """Hash of the rules themselves, so a new README or date in the zip does not count as a change"""
    h = hashlib.sha256()
    with zipfile.ZipFile(path) as z:
        for name in sorted(x for x in z.namelist() if "/api/" in x): h.update(name.encode() + b"\0" + z.read(name) + b"\0")
    return h.hexdigest()


def last_change(old, rules, path):
    """-> (time of the last run that really changed a rule in UTC, what changed)"""
    if old.get("rules") == rules and old.get("changed"): return old["changed"], old.get("what", "")
    before = published_rules()
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), what_changed(before, rules_in(path)) if before else ""


def save_state(new):
    """Writes state.json when the numbers changed, but at least once a week: without commits GitHub switches off the schedule after 60 days."""
    path = os.path.join(HERE, "data", "state.json"); old = read_state()
    week = time.strftime("%G-W%V", time.gmtime())
    if old.get("week") == week and all(old.get(k) == v for k, v in new.items()): return
    with open(path, "w", encoding="utf-8", newline="\n") as f: f.write(json.dumps(dict(new, week=week, saved=time.strftime("%Y-%m-%d", time.gmtime())), indent=1) + "\n")


def community():
    """Numbers of the last community run, for the picture"""
    try:
        with open(os.path.join(HERE, "data", "community.json"), encoding="utf-8") as f: x = json.load(f)
        r = dict(changed=str(x.get("changed") or ""), what=re.sub(r"[^\w .,:]+", " ", str(x.get("what") or ""))[:80], collections=int(x["collections"]), read=int(x["read"]), waiting=int(x["waiting"]), lists={k: int((x.get("lists") or {}).get(k, 0)) for k in ("server", "linux")}, levels={k: int(x["levels"][k]) for k in ("critical", "high")})
        return r if sum(r["levels"].values()) else None
    except (OSError, ValueError, KeyError, TypeError) as e: print("No numbers of the community rules:", type(e).__name__)


def main():
    with tempfile.TemporaryDirectory(prefix="rmig") as tmp:
        with zipfile.ZipFile(os.path.join(HERE, "tools", "rmig-1.3.0.zip")) as x: x.extractall(tmp)
        sys.path.insert(0, tmp); commit = sys.argv[1] if len(sys.argv) > 1 else latest_commit("SigmaHQ/sigma"); drivers_commit = latest_commit(loldrivers.REPO); drivers = loldrivers.rules(drivers_commit)
        total, levels, windows = sigma_rules.run(commit, os.path.join(HERE, "public"), drivers, drivers_commit); converted = sum(levels.values())
    path = os.path.join(HERE, "public", "sigma-rules-wazuh5.zip"); rules = rules_hash(path); changed, what = last_change(read_state(), rules, path)
    others = community(); newer = bool(others) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", others["changed"]) and others["changed"] > changed      # the picture shows the latest change of both downloads
    overview_image.draw(os.path.join(HERE, "assets", "overview.svg"), total, levels, windows, *((others["changed"], others["what"]) if newer else (changed, what)), others)
    print("SigmaHQ %s and LOLDrivers %s: %d rules checked, %d converted, %d of them from LOLDrivers" % (commit[:7], drivers_commit[:7], total, converted, len(drivers)))
    save_state(dict(commit=commit, loldrivers=drivers_commit, checked=total, converted=converted, rules=rules, changed=changed, what=what))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.path.join(HERE, "public", "notes.md"), encoding="utf-8") as q, open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f: f.write("# Sigma rules for Wazuh 5\n\n" + q.read())


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8"); main()
