# -*- coding: utf-8 -*-
"""Sucht aus den umgewandelten Regeln die heraus, die auf ein bestimmtes System passen und dort noch fehlen.

Grundlage ist meins.json. Die Datei liegt nur im Release-Entwurf, nie im Repo:
  nummern    {Regelnummer: [Kurzsumme des Titels, ...]}   schon vorhandene Regeln
  erkennung  [Kurzsumme der Erkennung, ...]               schon vorhanden, auch unter anderer Nummer
  quellen    Muster fuer Datenquellen, die es dort gibt
  dateien    Muster fuer Ordner oder Dateien, die zusaetzlich passen
  ohne       Muster fuer Ordner, Dateien oder Quellen, die nie passen
  nicht      ["Regelnummer Kurzsumme des Titels", ...]   schon angesehen und nicht gewollt
"""
import csv, glob, hashlib, json, os, re, shutil


def kurz(text): return hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]


def titel_summe(t):
    t = re.sub(r"\s*\(4\.x rule \d+\)\s*$", "", t or ""); t = re.sub(r"\{\{.*?\}\}|\$\([^)]*\)", " ", t)
    return kurz(re.sub(r"[\W_]+", " ", t).strip().lower()[:80])


def erkennung_summe(d): return kurz(json.dumps(d, sort_keys=True))


def erkennungen(ordner):
    aus = {}
    for p in glob.glob(os.path.join(glob.escape(ordner), "Paket", "integrations", "*", "rules", "*.json")):
        with open(p, encoding="utf-8") as f: x = json.load(f)["resource"]
        m = re.search(r"4\.x rule (\d+)", json.dumps(x))
        if m: aus.setdefault(m[1], set()).add(erkennung_summe(x.get("detection")))
    return aus


def waehle(ordner, m):
    """-> {neu: [...], belegt: [...], weg: {Grund: Anzahl}}; jede fertige Regel landet genau einmal"""
    with open(os.path.join(ordner, "ergebnis.json"), encoding="utf-8") as f: zeilen = json.load(f)["zeilen"]
    da, nicht, bekannt = m["nummern"], set(m.get("nicht") or []), set(m.get("erkennung") or []); erk = erkennungen(ordner)
    muster = {k: re.compile(m[k], re.I) if m.get(k) else None for k in ("quellen", "dateien", "ohne")}
    aus = dict(neu=[], belegt=[], weg={})
    def weg(g): aus["weg"][g] = aus["weg"].get(g, 0) + 1
    for z in zeilen:
        if z["status"] != "gruen": continue
        nr, datei = z["nr"], z.get("datei") or ""; e = erk.get(nr) or set()
        passt = (muster["quellen"] and muster["quellen"].search(z.get("quelle") or "")) or (muster["dateien"] and muster["dateien"].search(datei))
        if nr in da and (titel_summe(z["titel"]) in da[nr] or e & bekannt): weg("Hast du schon")
        elif e and e <= bekannt: weg("Hast du schon unter einer anderen Nummer")
        elif not passt or (muster["ohne"] and muster["ohne"].search(datei + " " + (z.get("quelle") or ""))): weg("Dafür liefert dein System keine Daten")
        elif z.get("stufe5") == "Info": weg("Nur Info, meldet nichts Wichtiges")
        elif "%s %s" % (nr, titel_summe(z["titel"])) in nicht: weg("Schon angesehen und nicht gewollt")
        elif nr in da: aus["belegt"].append(z)
        else: aus["neu"].append(z)
    return aus


def lauf(erg, ziel, meins, namen, md):
    """Legt den Ordner ziel neu an, gibt den Text fuer den Bericht zurueck"""
    with open(meins, encoding="utf-8") as f: m = json.load(f)
    merk = os.path.join(erg, "neu.json"); alt = None
    if os.path.exists(merk):
        with open(merk, encoding="utf-8") as f: alt = set(json.load(f))
    shutil.rmtree(ziel, ignore_errors=True); os.makedirs(ziel); w, jetzt, tabelle, zahl = [], [], [], 0
    for n in namen:
        o = os.path.join(erg, n)
        if not os.path.isdir(o): continue
        a = waehle(o, m); w.append("\n### %s\n" % md(n)); w += ["- %s: %d" % (g, x) for g, x in sorted(a["weg"].items(), key=lambda t: -t[1])]
        for art, kopf in (("neu", "Neu für dich"), ("belegt", "Passt, aber die Nummer ist bei dir schon mit einer anderen Regel belegt")):
            if not a[art]: continue
            w.append("\n**%s: %d**\n" % (kopf, len(a[art]))); d = os.path.join(ziel, n if art == "neu" else n + " - Nummer belegt"); os.makedirs(d)
            for z in a[art]:
                k = "%s %s" % (n, z["nr"]); jetzt.append(k); frisch = alt is not None and k not in alt; zahl += 1
                w.append("- %s%s %s (%s, %s)" % ("🆕 " if frisch else "", md(z["nr"]), md(z["titel"]), md(z["stufe5"]), md(z["datei"].split("/")[0])))
                shutil.copy2(os.path.join(o, z["ausgabe"]), d); tabelle.append([n, z["nr"], z["titel"], z["stufe4"], z["stufe5"], z["datei"], "ja" if frisch else "", "" if art == "neu" else "Nummer belegt"])
    with open(os.path.join(ziel, "Liste.csv"), "w", encoding="utf-8-sig", newline="") as f:
        c = csv.writer(f, delimiter=";"); c.writerow(["Repo", "Nummer", "Titel", "Stufe Wazuh 4", "Stufe Wazuh 5", "Datei", "Seit dem letzten Lauf dazugekommen", "Hinweis"])
        c.writerows([["'" + x if isinstance(x, str) and x[:1] in "=+-@" and x else x for x in z] for z in tabelle])      # fremder Text darf in Excel keine Formel werden
    with open(merk, "w", encoding="utf-8", newline="\n") as f: json.dump(sorted(jetzt), f)
    dazu = "" if alt is None else " Seit dem letzten Lauf dazugekommen: %d (🆕)." % len(set(jetzt) - alt)
    return "\n## Neu für dich: %d Regeln\n\nDie Dateien dazu liegen in neu-fuer-dich.zip.%s\n" % (zahl, dazu) + "\n".join(w) + "\n"
