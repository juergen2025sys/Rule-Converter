# -*- coding: utf-8 -*-
"""Wandelt alle Repos aus repos.txt um, wenn sich dort etwas geaendert hat. Aufruf: lauf.py [--neu]

Ergebnis:  ergebnis/<besitzer>_<repo>/   Bericht: BERICHT.md   Merker: stand.json
Nur stand.json (Zahlen, keine Regeln) kommt ins Repo. Regeln und Bericht legt der Workflow als Release-Entwurf ab,
weil viele Regel-Repos keine Lizenz zum Weitergeben haben.
Klappt ein Repo nicht, bleibt sein altes Ergebnis stehen. Ein Wazuh-Server wird nicht benutzt.
"""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request, zipfile

sys.dont_write_bytecode = True
HIER = os.path.dirname(os.path.abspath(__file__)); KERN = os.path.join(HIER, "kern"); ERG = os.path.join(HIER, "ergebnis"); STAND = os.path.join(HIER, "stand.json")
sys.path.insert(0, KERN)
import kern  # noqa: E402
sys.path.insert(0, HIER)
import auswahl  # noqa: E402
import sigma_lauf  # noqa: E402

SIGMA = dict(wem="SigmaHQ", was="sigma", rest=[])
ZEIT = 25 * 60      # hoechstens 25 Minuten je Repo
EN = {"gruen": "ready", "gelb": "manual work", "rot": "not possible", "grau": "not needed"}
NAMEN = {"gruen": "Fertig", "gelb": "Handarbeit", "rot": "Geht nicht", "grau": "Nicht nötig"}


def liste():
    aus, falsch, da = [], [], set()
    for z in open(os.path.join(HIER, "repos.txt"), encoding="utf-8-sig"):
        z = z.split("#", 1)[0].strip()
        if not z: continue
        try: wem, was, rest, _ = kern.adresse(z)
        except kern.Fehler as f: falsch.append((z, str(f))); continue
        name = re.sub(r"[^\w.-]+", "_", "_".join([wem, was] + rest))[:100].strip(".")
        if name.lower() in da: continue
        da.add(name.lower()); aus.append(dict(url=z, wem=wem, was=was, rest=rest, name=name))
    return aus, falsch


def fassung(r):
    """Neuester Stand (Commit) des Repos, ohne es zu laden"""
    a = urllib.request.Request("https://github.com/%s/%s/info/refs?service=git-upload-pack" % (r["wem"], r["was"]), headers={"User-Agent": "git/Wazuh-Regel-Wandler"})
    try:
        with urllib.request.urlopen(a, timeout=60) as x: t = x.read(50 * kern.MB).decode("utf-8", "replace")
    except urllib.error.HTTPError as f: raise kern.Fehler("Das Repo gibt es nicht mehr, oder es ist privat." if f.code in (401, 403, 404) else "GitHub antwortet mit Fehler %d." % f.code)
    except (urllib.error.URLError, OSError): raise kern.Fehler("GitHub ist nicht erreichbar.")
    refs = {}
    for sha, name in re.findall(r"([0-9a-f]{40}) ([^\s\0]+)", t): refs.setdefault(name, sha)
    ziele = ["HEAD"] if not r["rest"] else [k + "/".join(r["rest"][:i]) for i in range(1, len(r["rest"]) + 1) for k in ("refs/heads/", "refs/tags/")]
    for x in ziele:
        if x in refs: return refs[x]
    if r["rest"] and re.fullmatch(r"[0-9a-f]{40}", r["rest"][0]): return r["rest"][0]
    raise kern.Fehler("Der Zweig in der Adresse wurde nicht gefunden.")

def summe_kern():
    h = hashlib.sha256()
    for n in sorted(os.listdir(KERN)):
        p = os.path.join(KERN, n)
        if os.path.isfile(p): h.update(n.encode() + open(p, "rb").read())
    return h.hexdigest()[:16] + "-alle"


def wandle(r, tmp, zeug, stock):
    ziel = os.path.join(tmp, "z_" + r["name"]); umg = {k: v for k, v in os.environ.items() if "TOKEN" not in k.upper() and "SECRET" not in k.upper()}; umg.update(PYTHONPATH=zeug, PYTHONUTF8="1")
    try: p = subprocess.run([sys.executable, "-B", os.path.join(KERN, "kern.py"), "alles", "--alle", "--url", r["url"], "--arbeit", os.path.join(tmp, "a_" + r["name"]), "--stock", stock, "--ziel", ziel],
                            capture_output=True, text=True, encoding="utf-8", timeout=ZEIT, env=umg)
    except subprocess.TimeoutExpired: raise kern.Fehler("Hat länger als 25 Minuten gedauert und wurde abgebrochen.")
    m = [json.loads(z) for z in p.stdout.splitlines() if z.startswith("{")]
    for x in m:
        if x["art"] == "fehler": print(x.get("einzelheiten") or "", file=sys.stderr); raise kern.Fehler(x["text"])
    e = next((x for x in m if x["art"] == "ergebnis"), None)
    if p.returncode or not e: raise kern.Fehler("Der Umwandler ist abgestürzt: " + p.stderr.strip()[-300:])
    return e["ordner"]


def regeln(ordner):
    d = os.path.join(ordner, "Regeln")
    return {n[:-4]: open(os.path.join(d, n), encoding="utf-8").read() for n in os.listdir(d) if n.endswith(".yml")} if os.path.isdir(d) else {}


def titel(t):
    m = re.match(r"title: (.*)", t)
    try: return json.loads(m[1])
    except Exception: return ""


def md(s): return re.sub(r"([\\`*_{}\[\]<>|#@])", r"\\\1", re.sub(r"\s+", " ", str(s)))[:160]


def aufzaehlung(kopf, nummern, texte, w):
    if not nummern: return
    w.append("\n<details><summary>%s: %d</summary>\n" % (kopf, len(nummern))); w += ["- %s %s" % (md(n), md(titel(texte[n]))) for n in nummern[:300]]
    if len(nummern) > 300: w.append("- und %d weitere, siehe Regeln.csv" % (len(nummern) - 300))
    w.append("\n</details>")


def summary(en, falsch, fehler):
    """Public page of the run: numbers only, no rule titles"""
    z = ["# Rule Converter", "", "| Repository | Status | " + " | ".join(x.capitalize() for x in EN.values()) + " |", "|" + "---|" * (len(EN) + 2)]
    z += ["| %s/%s | %s | %s |" % (md(r["wem"]), md(r["was"]), was, " | ".join(str((zahl or {}).get(x, "")) for x in EN)) for r, zahl, was in en]
    if falsch: z += ["", "%d line(s) in repos.txt are not valid GitHub addresses." % len(falsch)]
    if fehler: z += ["", "%d error(s). Details are in the report of the draft release." % fehler]
    p = os.path.join(HIER, "public", "notes.md")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f: z += ["", "## Sigma", "", f.read()]
    return "\n".join(z) + "\n"


def main():
    meins, neu_dir, sig_dir, sig_text = os.path.join(HIER, "meins.json"), os.path.join(HIER, "neu-fuer-dich"), os.path.join(HIER, "neu-sigma"), ""
    neu = "--neu" in sys.argv[1:]; repos, falsch = liste(); alt = json.load(open(STAND, encoding="utf-8")) if os.path.exists(STAND) else {}
    k = summe_kern(); stand, w, en, fehler, geaendert = {}, [], [], len(falsch), 0; os.makedirs(ERG, exist_ok=True)
    for z, f in falsch: w.append("\n## ⚠️ %s\n\n%s Bitte die Zeile in repos.txt ändern." % (md(z), md(f)))
    with tempfile.TemporaryDirectory(prefix="wandler") as tmp:
        zeug, stock = os.path.join(tmp, "werkzeug"), os.path.join(tmp, "stock")
        with zipfile.ZipFile(os.path.join(KERN, "werkzeug.zip")) as x: x.extractall(zeug)
        with zipfile.ZipFile(os.path.join(KERN, "standardregeln-4.14.12.zip")) as x: x.extractall(stock)
        for r in repos:
            n = r["name"]; a = alt.get(n) or {}; ziel = os.path.join(ERG, n); print("==", r["url"], flush=True); w.append("\n## %s/%s\n" % (md(r["wem"]), md(r["was"])))
            try:
                c = fassung(r)
                if not neu and a.get("commit") == c and a.get("kern") == k and os.path.isdir(ziel): stand[n] = a; w.append("Seit dem letzten Umwandeln am %s hat sich nichts geändert." % a.get("am")); print("unchanged"); en.append((r, stand[n].get("zahl"), "unchanged")); continue
                da = wandle(r, tmp, zeug, stock); vor, nach = regeln(ziel), regeln(da)
                e = json.load(open(os.path.join(da, "ergebnis.json"), encoding="utf-8")); zahl = e["zahl"]
                weg = os.path.join(tmp, "alt_" + n)
                if os.path.isdir(ziel): shutil.move(ziel, weg)
                try: shutil.copytree(da, ziel)
                except Exception:
                    shutil.rmtree(ziel, ignore_errors=True)
                    if os.path.isdir(weg): shutil.move(weg, ziel)
                    raise
                stand[n] = dict(commit=c, kern=k, am=time.strftime("%d.%m.%Y"), zahl=zahl); geaendert += 1
                w.append("| " + " | ".join(NAMEN.values()) + " |\n|" + "---|" * len(NAMEN) + "\n| " + " | ".join(str(zahl[x]) for x in NAMEN) + " |\n"); w += ["- " + h for h in e["hinweise"]]
                if vor:
                    p, m = sorted(set(nach) - set(vor)), sorted(set(vor) - set(nach)); u = sorted(x for x in nach if x in vor and nach[x] != vor[x])
                    if not (p or m or u): w.append("\nDie fertigen Regeln sind gleich geblieben.")
                    aufzaehlung("Neue Regeln", p, nach, w); aufzaehlung("Geänderte Regeln", u, nach, w); aufzaehlung("Weggefallene Regeln", m, vor, w)
                else: w.append("\nZum ersten Mal umgewandelt.")
                w.append("\nErgebnis: Ordner %s in ergebnis.zip" % md(n)); print("done", {EN[x]: zahl[x] for x in EN}); en.append((r, zahl, "converted"))
            except (kern.Fehler, OSError, subprocess.SubprocessError, ValueError) as f:
                fehler += 1; w.append("⚠️ Hat nicht geklappt: %s%s" % (md(f), " Das alte Ergebnis bleibt stehen." if os.path.isdir(ziel) else "")); print("ERROR, details are in the report of the draft release"); en.append((r, None, "failed"))
                if a: stand[n] = a
        sys.path.insert(0, zeug); shutil.rmtree(sig_dir, ignore_errors=True); print("== Sigma", flush=True)      # Sigma dauert nur Sekunden, deshalb jedes Mal
        try: c = fassung(SIGMA); offen, sig_text = sigma_lauf.lauf(kern, c, ERG, sig_dir, meins, md, os.path.join(HIER, "public")); w.append(offen); stand["_sigma"] = dict(commit=c); print("done")
        except Exception as f: fehler += 1; w.append("\n## ⚠️ Sigma\n\nHat nicht geklappt: %s" % md(type(f).__name__)); print("ERROR in Sigma:", type(f).__name__); shutil.rmtree(os.path.join(HIER, "public"), ignore_errors=True); stand.update({"_sigma": alt["_sigma"]} if "_sigma" in alt else {})
    for n in sorted(os.listdir(ERG)):
        if n != sigma_lauf.NAME and os.path.isdir(os.path.join(ERG, n)) and n not in {r["name"] for r in repos}:
            if falsch or not repos: w.append("\n## %s\n\nSteht nicht mehr richtig in repos.txt. Das alte Ergebnis bleibt vorerst liegen." % md(n))   # vielleicht nur vertippt
            else: shutil.rmtree(os.path.join(ERG, n)); w.append("\n## %s\n\nSteht nicht mehr in repos.txt, das Ergebnis wurde entfernt." % md(n))
    kopf = "# Bericht vom %s\n\n%d Repos geprüft, %d neu umgewandelt, %d mit Fehler.\n\n„Fertig“ heißt: umgewandelt und vom Programm geprüft. Ob ein Wazuh-Server die Regel annimmt, zeigt erst ein Test auf dem Server." % (time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime()), len(repos), geaendert, fehler)
    if not repos: kopf += "\n\nIn repos.txt steht noch kein Repo."
    t = kopf + "\n" + "\n".join(w) + "\n"
    kurz = re.sub(r"\n<details><summary>(.*?)</summary>.*?</details>", r"\n- \1", t, flags=re.S)      # ohne Regel-Titel, fuer die oeffentliche Seite des Laufs
    if len(t) > 60000: t = kurz + "\nDie Listen waren zu lang für diese Seite, siehe Regeln.csv in ergebnis.zip.\n"
    if os.path.exists(meins):      # nur in den Entwurf, nie in kurz oder ins oeffentliche Protokoll
        try: text = auswahl.lauf(ERG, neu_dir, meins, [r["name"] for r in repos], md); i = t.find("\n## "); i = len(t) if i < 0 else i; t = t[:i] + (text if len(text) < 60000 else text[:text.find("\n### ")] + "\nDie Liste ist zu lang für diese Seite, siehe Liste.csv in neu-fuer-dich.zip.\n") + t[i:]
        except Exception as f: fehler += 1; shutil.rmtree(neu_dir, ignore_errors=True); t += "\n## ⚠️ Auswahl\n\nDie Auswahl für dein System hat nicht geklappt: %s\n" % md(repr(f)); print("ERROR in the selection")
    if sig_text:      # ebenfalls nur in den Entwurf
        os.makedirs(neu_dir, exist_ok=True); shutil.move(os.path.join(sig_dir, "Sigma"), os.path.join(neu_dir, "Sigma"))
        if len(t) + len(sig_text) > 120000: sig_text = sigma_lauf.ohne_liste(sig_text)      # GitHub nimmt hoechstens 125.000 Zeichen
        i = t.find("\n## "); i = len(t) if i < 0 else i; t = t[:i] + sig_text + t[i:]
    shutil.rmtree(sig_dir, ignore_errors=True)
    stand["_lauf"] = time.strftime("%d.%m.%Y")      # so gibt es jede Woche eine Aenderung, sonst schaltet GitHub den Zeitplan nach 60 Tagen ab
    for p, x in ((os.path.join(HIER, "BERICHT.md"), t), (STAND, json.dumps(stand, ensure_ascii=False, indent=1, sort_keys=True) + "\n")):
        with open(p, "w", encoding="utf-8", newline="\n") as f: f.write(x)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f: f.write(summary(en, falsch, fehler))
    return 1 if fehler else 0      # rot in GitHub, damit du eine Mail bekommst; gespeichert wird trotzdem


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8"); sys.stderr.reconfigure(encoding="utf-8"); sys.exit(main())
