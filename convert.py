# -*- coding: utf-8 -*-
"""Converts the current SigmaHQ rules for Wazuh 5.

Writes public/sigma-rules-wazuh5.zip, public/notes.md and state.json. Nothing is sent to a Wazuh server.
"""
import json, os, re, sys, tempfile, time, urllib.request, zipfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sigma_rules  # noqa: E402


def latest_commit():
    """Current commit of SigmaHQ, without downloading the repository"""
    request = urllib.request.Request("https://github.com/SigmaHQ/sigma/info/refs?service=git-upload-pack", headers={"User-Agent": "git/rule-converter"})
    with urllib.request.urlopen(request, timeout=60) as x: text = x.read(50 << 20).decode("utf-8", "replace")
    m = re.search(r"([0-9a-f]{40}) HEAD", text)
    if not m: raise ValueError("SigmaHQ: no current commit found")
    return m[1]


def main():
    with tempfile.TemporaryDirectory(prefix="rmig") as tmp:
        with zipfile.ZipFile(os.path.join(HERE, "tools", "rmig-1.3.0.zip")) as x: x.extractall(tmp)
        sys.path.insert(0, tmp); commit = sys.argv[1] if len(sys.argv) > 1 else latest_commit()
        total, converted = sigma_rules.run(commit, os.path.join(HERE, "public"))
    print("SigmaHQ %s: %d rules checked, %d converted" % (commit[:7], total, converted))
    # The date changes every week. Without any commits GitHub would switch off the schedule after 60 days.
    state = dict(commit=commit, checked=total, converted=converted, last_run=time.strftime("%Y-%m-%d", time.gmtime()))
    with open(os.path.join(HERE, "state.json"), "w", encoding="utf-8", newline="\n") as f: f.write(json.dumps(state, indent=1) + "\n")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.path.join(HERE, "public", "notes.md"), encoding="utf-8") as q, open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f: f.write("# Sigma rules for Wazuh 5\n\n" + q.read())


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8"); main()
