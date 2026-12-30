# -*- coding: utf-8 -*-
"""Kern des Wazuh-Regel-Wandlers: laedt ein GitHub-Repo, sucht Wazuh-4-Regeln und wandelt sie mit dem Wazuh-Werkzeug rmig um.

  kern.py suchen  --url <GitHub-Adresse> --arbeit <Ordner>
  kern.py wandeln --arbeit <Ordner> --stock <ruleset-Ordner> --ziel <Ordner> [--ordner <Datei mit JSON-Liste>] [--alle]
  kern.py alles   --url ... --arbeit ... --stock ... --ziel ... [--alle]

Ausgabe: eine JSON-Zeile je Meldung. Es wird kein Wazuh-Server benutzt und nichts eingespielt.
"""
import argparse, collections, contextlib, csv, html, io, json, os, re, shutil, sys, threading, time, urllib.error, urllib.parse, urllib.request, uuid, zipfile

sys.dont_write_bytecode = True
MB = 1024 * 1024
GRENZE_ZIP, GRENZE_XML, GRENZE_LISTE = 400 * MB, 8 * MB, 20 * MB
GRENZE_DECODER, GRENZE_REGEL, GRENZE_BEDINGUNG, GRENZE_WORTE, GRENZE_MUSTER = 50000, 50000, 4000, 120, 1000
AUSGABE = sys.stdout


class Fehler(Exception):
    pass


def sag(art, **mehr):
    AUSGABE.write(json.dumps(dict(art=art, **mehr), ensure_ascii=False) + "\n"); AUSGABE.flush()


# ---------------------------------------------------------------- GitHub

def adresse(url):
    """GitHub-Adresse -> (Besitzer, Repo, [Teile hinter tree/blob], ist_datei)"""
    u = url.strip().strip("<>\"' ")
    if re.fullmatch(r"[A-Za-z0-9][\w.-]*/[\w.-]+", u) and not u.lower().startswith(("github.com/", "www.")): u = "https://github.com/" + u
    if not re.match(r"(?i)https?://", u): u = "https://" + u
    p = urllib.parse.urlsplit(u); wirt = (p.hostname or "").lower(); t = [urllib.parse.unquote(x) for x in p.path.split("/") if x]
    if wirt == "raw.githubusercontent.com" and len(t) >= 4: t = t[:2] + ["blob"] + (t[4:] if t[2:4] == ["refs", "heads"] else t[2:])
    elif wirt not in ("github.com", "www.github.com"): raise Fehler("Das ist keine GitHub-Adresse. Beispiel: https://github.com/name/repo")
    if len(t) < 2: raise Fehler("In der Adresse fehlt das Repo. Beispiel: https://github.com/name/repo")
    wem, was = t[0], re.sub(r"(?i)\.git$", "", t[1])
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", wem) or not re.fullmatch(r"[\w.-]+", was) or was in (".", ".."): raise Fehler("Die GitHub-Adresse ist ungültig.")
    rest = t[3:] if len(t) > 3 and t[2] in ("tree", "blob") else []
    return wem, was, rest, len(t) > 2 and t[2] == "blob"


def hole(url, ziel):
    a = urllib.request.Request(url, headers={"User-Agent": "Wazuh-Regel-Wandler"})
    with urllib.request.urlopen(a, timeout=40) as r, open(ziel, "wb") as f:
        if urllib.parse.urlsplit(r.geturl()).hostname != "codeload.github.com": raise Fehler("GitHub hat auf eine fremde Adresse umgeleitet.")
        n, zuletzt = 0, 0
        while True:
            b = r.read(256 * 1024)
            if not b: return n
            n += len(b); f.write(b)
            if n > GRENZE_ZIP: raise Fehler("Das Repo ist größer als 400 MB. Bitte die Adresse eines Unterordners oder eines kleineren Repos nehmen.")
            if time.time() - zuletzt > .3: zuletzt = time.time(); sag("stand", schritt="laden", text="%.1f MB geladen" % (n / MB))


def lade_repo(url, zipdatei):
    wem, was, rest, datei = adresse(url)
    versuche = [("HEAD", "")] if not rest else [("/".join(rest[:i]), "/".join(rest[i:])) for i in range(1, min(len(rest), 6) + 1)]
    for zweig, pfad in versuche:
        try:
            n = hole("https://codeload.github.com/%s/%s/zip/%s" % (wem, was, urllib.parse.quote(zweig, safe="/")), zipdatei)
            return dict(besitzer=wem, repo=was, zweig=zweig, pfad=pfad, groesse=n)
        except urllib.error.HTTPError as f:
            if f.code != 404: raise Fehler("GitHub antwortet mit Fehler %d. Bitte später noch einmal versuchen." % f.code)
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as f: raise Fehler("GitHub ist nicht erreichbar: %s" % getattr(f, "reason", f))
    raise Fehler("Dieses Repo gibt es nicht, oder es ist privat: %s/%s" % (wem, was))


VERBOTEN = re.compile(r'[<>:"|?*\x00-\x1f]')
GERAETE = re.compile(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\..*)?$")


def sicher(pfad):
    """Pfad aus der ZIP-Datei ohne Ausbruch und ohne unter Windows verbotene Namen, sonst None"""
    teile = []
    for t in pfad.replace("\\", "/").split("/"):
        if t in ("", "."): continue
        if t == "..": return None
        t = VERBOTEN.sub("_", t).rstrip(" .") or "_"; teile.append("_" + t if GERAETE.match(t) else t)
    p = "/".join(teile)
    return p if len(p) <= 150 else "/".join([format(uuid.uuid5(uuid.NAMESPACE_URL, "/".join(teile[:-1])).int % 16 ** 8, "08x"), teile[-1][-100:]])


def packe_aus(zipdatei, ziel, unter):
    unter = unter.strip("/"); lizenz = None; zahl = 0
    try: z = zipfile.ZipFile(zipdatei)
    except zipfile.BadZipFile: raise Fehler("Die geladene Datei ist beschädigt. Bitte noch einmal versuchen.")
    with z:
        for i in z.infolist():
            if i.is_dir() or (i.external_attr >> 28) == 0xA: continue
            innen = i.filename.split("/", 1)[-1]; name = innen.rsplit("/", 1)[-1]; klein = name.lower()
            if "/" not in innen and re.match(r"(?i)(licen[cs]e|copying)(\.|$)", name) and i.file_size < MB: lizenz = z.read(i).decode("utf-8", "replace")
            if unter and innen != unter and not innen.startswith(unter + "/"): continue
            xml = klein.endswith(".xml"); liste = "." not in name or "lists/" in innen.lower() and not klein.endswith((".cdb", ".md", ".py", ".sh", ".yml", ".yaml", ".json"))
            conf = klein.startswith("ossec") and ".conf" in klein
            if not (xml or liste or conf) or i.file_size > (GRENZE_LISTE if liste else GRENZE_XML): continue
            p = sicher(innen)
            if not p: continue
            o = os.path.join(ziel, *p.split("/")); os.makedirs(os.path.dirname(o), exist_ok=True)
            with z.open(i) as q, open(o, "wb") as f: shutil.copyfileobj(q, f)
            zahl += 1
    return lizenz, zahl


def durchsuche(quelle):
    """Wazuh-4-Dateien im Baum: [{datei, ordner, art, regeln, decoder}]"""
    from rmig import fsutil
    from rmig.scan import classify_xml
    aus = []
    for rel in fsutil.walk_files(quelle):
        if not rel.lower().endswith(".xml"): continue
        text = fsutil.read_bytes(os.path.join(quelle, rel)).decode("utf-8", "replace"); art = classify_xml(text)
        if art == "other": continue
        r, d = len(re.findall(r"<rule\s[^>]*\bid\s*=", text)), len(re.findall(r"<decoder\s[^>]*\bname\s*=", text))
        if r or d: aus.append(dict(datei=rel, ordner=os.path.dirname(rel).replace("\\", "/") or "(Hauptordner)", art=art, regeln=r, decoder=d))
    return aus


def suchen(url, arbeit):
    leere(arbeit); sag("stand", schritt="laden", text="Verbinde mit GitHub")
    z = os.path.join(arbeit, "repo.zip"); info = lade_repo(url, z)
    sag("stand", schritt="suchen", text="Suche Regeln und Decoder"); q = os.path.join(arbeit, "quelle")
    lizenz, _ = packe_aus(z, q, info["pfad"]); os.remove(z); funde = durchsuche(q) if os.path.isdir(q) else []
    if not any(f["regeln"] for f in funde): raise Fehler("In %s/%s sind keine Wazuh-4-Regeln (XML)." % (info["besitzer"], info["repo"]))
    g = collections.OrderedDict()
    for f in funde:
        x = g.setdefault(f["ordner"], dict(ordner=f["ordner"], dateien=0, regeln=0, decoder=0)); x["dateien"] += 1; x["regeln"] += f["regeln"]; x["decoder"] += f["decoder"]
    info.update(url=url.strip(), lizenz=bool(lizenz), funde=funde); schreib(os.path.join(arbeit, "info.json"), json.dumps(info, ensure_ascii=False))
    if lizenz: schreib(os.path.join(arbeit, "lizenz.txt"), lizenz)
    sag("funde", besitzer=info["besitzer"], repo=info["repo"], zweig=info["zweig"], pfad=info["pfad"], regeln=sum(f["regeln"] for f in funde), decoder=sum(f["decoder"] for f in funde),
        dateien=len(funde), gruppen=list(g.values()))
    return info


def leere(ordner):
    """Nur Arbeitsordner loeschen, die dieses Programm selbst angelegt hat"""
    marke = os.path.join(ordner, ".wandler")
    if os.path.isdir(ordner) and os.listdir(ordner):
        if not os.path.exists(marke): raise Fehler("Der Arbeitsordner gehört nicht zu diesem Programm: " + ordner)
        for n in ("quelle", "auswahl", "rmig"): shutil.rmtree(os.path.join(ordner, n), ignore_errors=True)
        for n in ("repo.zip", "info.json", "lizenz.txt"):
            with contextlib.suppress(FileNotFoundError): os.remove(os.path.join(ordner, n))
    os.makedirs(ordner, exist_ok=True); schreib(marke, "")


def schreib(p, text):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="\n") as f: f.write(text)


# ---------------------------------------------------------------- Gruende auf Deutsch

GRUND = {
    "RM-R-FREQUENCY": "Zählt Ereignisse über eine Zeit (z. B. 10-mal in 2 Minuten). Das braucht in Wazuh 5 einen eigenen Monitor.",
    "RM-R-CORRELATION": "Verknüpft mehrere Ereignisse miteinander. Das können Regeln in Wazuh 5 nicht.",
    "RM-R-FTS": "Reagiert auf „zum ersten Mal gesehen“. Dafür gibt es in Wazuh 5 keine direkte Entsprechung.",
    "RM-R-CHECK-DIFF": "Vergleicht mit dem vorigen Ereignis. Das können Regeln in Wazuh 5 nicht.",
    "RM-R-TIME": "Hängt an Uhrzeit oder Wochentag. Das können Regeln in Wazuh 5 nicht.",
    "RM-R-COMPILED": "Ruft fest eingebauten Programmcode von Wazuh 4 auf.",
    "RM-R-SILENCER-STOCK": "Schaltet eine mitgelieferte Regel stumm. In Wazuh 5 lassen sich mitgelieferte Regeln nicht ändern.",
    "RM-R-OVERWRITE-STOCK": "Überschreibt eine mitgelieferte Regel. In Wazuh 5 lassen sich mitgelieferte Regeln nicht ändern.",
    "RM-R-NO-SOURCE": "Es ist nicht erkennbar, zu welcher Protokollquelle die Regel gehört.",
    "RM-R-IF-LEVEL": "Hängt an allen Regeln ab einer bestimmten Stufe. Das gibt es in Wazuh 5 nicht.",
    "RM-R-PARENT-RECIPE": "Die Elternregel braucht Handarbeit, deshalb auch diese.",
    "RM-R-LABEL-UNAVAILABLE": "Die Bedingung braucht eine Markierung, die ein mitgelieferter Decoder nicht setzt.",
    "RM-R-RE-UNSUPPORTED": "Das Suchmuster versteht Wazuh 5 nicht.",
    "RM-R-MULTI-SOURCE": "Gehört zu mehreren Protokollquellen. In Wazuh 5 darf es nur eine sein.",
    "RM-R-FEED-NO-SELECTOR": "Es fehlt ein Merkmal, an dem Wazuh 5 die Ereignisse erkennt.",
    "RM-R-DUPLICATE-ID": "Die Regelnummer gibt es im Repo schon. Wazuh 4 nimmt nur die erste.",
    "RM-R-FILE-SHADOWED": "Die Datei würde schon Wazuh 4 nicht laden.",
    "RM-R-PARENT-NOT-LOADED": "Die Elternregel fehlt. Auch Wazuh 4 würde diese Regel verwerfen.",
    "RM-R-STOCK-COPY": "Ist eine unveränderte Kopie einer mitgelieferten Regel.",
    "RM-R-GROUPING-ONLY": "Fasst nur andere Regeln zusammen und alarmiert nicht selbst.",
    "RM-R-OVERWRITE-MERGED": "Überschreibt eine andere Regel im Repo und ist dort schon eingerechnet.",
    "RM-R-SILENCER": "Verhindert nur Alarme anderer Regeln und ist dort als Ausnahme eingebaut.",
    "RM-R-TELEMETRY": "Alarmiert auch in Wazuh 4 nicht (Stufe zu niedrig).",
    "RM-R-TELEMETRY-UNTAGGED": "Alarmiert auch in Wazuh 4 nicht (Stufe zu niedrig).",
    "RM-S-STOCK-COVERED": "Wazuh 5 bringt dafür schon eine gleichwertige Regel mit.",
    "RM-F-UNMAPPED": "Ein Feld hat in Wazuh 5 noch keinen Platz und muss zugeordnet werden.",
    "RM-F-DROPPED": "Ein nötiges Feld wurde weggelassen.",
    "RM-F-JSON-PATH": "Ein Feldname enthält Zeichen, die Wazuh 5 nicht erlaubt.",
    "RM-S-NO-EQUIVALENT": "Baut auf einer mitgelieferten Wazuh-4-Regel auf, für die Wazuh 5 keine bekannte Entsprechung hat.",
    "RM-S-INVALID-ENTRY": "Die Zuordnung zu Wazuh 5 ist ungültig.",
    "RM-S-WIN-FULL-LOG": "Durchsucht das rohe Windows-Ereignis. Das sieht in Wazuh 5 anders aus.",
    "RM-S-WIN-CONDITION": "Ein Windows-Feld hat in Wazuh 5 keine Entsprechung.",
    "RM-S-WIN-DISCARDED": "Wazuh 5 verwirft dieses Windows-Ereignis, die Regel könnte nie auslösen.",
    "RM-D-PLUGIN": "Der Decoder ruft eingebauten Programmcode von Wazuh 4 auf.",
    "RM-D-ACCUMULATE": "Der Decoder sammelt Daten über mehrere Ereignisse.",
    "RM-D-JSON-CATCHALL": "Der Decoder nimmt jedes JSON-Ereignis an. Es fehlt ein Merkmal zur Unterscheidung.",
    "RM-D-STOCK-PARENT": "Der übergeordnete Decoder von Wazuh 4 fehlt in Wazuh 5.",
    "RM-D-REGEX-UNSUPPORTED": "Das Suchmuster im Decoder versteht Wazuh 5 nicht.",
    "RM-D-HELPER-UNAVAILABLE": "Der Decoder braucht eine Funktion, die Wazuh 5 nicht hat.",
    "RM-L-MISSING": "Die Liste, die diese Regel braucht, fehlt im Repo.",
    "RM-L-KEY-VALUE-INVERTED": "Der Listenvergleich arbeitet in Wazuh 5 anders herum.",
    "RM-X-UNKNOWN-ELEMENT": "Enthält ein Element, das auch Wazuh 4 nicht kennt.",
    "RM-X-INVALID": "Ist fehlerhaft, auch Wazuh 4 würde sie ablehnen.",
    "RM-R-IGNORE": "Wiederholte Alarme werden in Wazuh 5 nicht unterdrückt.",
    "RM-R-RE-DIALECT": "Das Suchmuster wurde an Wazuh 5 angepasst und kann leicht anders treffen.",
    "RM-S-WIN-APPROXIMATE": "Das Windows-Feld heißt in Wazuh 5 anders und passt nicht ganz genau.",
    "RM-S-INTEGRATION-DISABLED": "Die passende Integration ist in Wazuh 5 ab Werk ausgeschaltet.",
    "RM-S-BROAD-SELECTION": "Kann auch Ereignisse anderer Programme derselben Quelle treffen.",
    "RM-F-NOT-STORED": "Ein Feld wird geprüft, aber in Wazuh 5 nicht gespeichert.",
    "RM-L-PREFIX-KEYS": "Netzbereiche in der Liste gelten nur für IPv4.",
    "RM-D-SHADOWED-ROOT": "In Wazuh 4 kam ein anderer Decoder zuerst dran.",
    "RM-X-LITERAL-SYNTAX": "Das Muster enthält Zeichen, die Wazuh 4 wörtlich nimmt. Vermutlich war es anders gemeint.",
}
STILL = {"RM-R-OPTIONS", "RM-R-SHADOWING", "RM-R-TITLE-SUFFIXED", "RM-D-DUAL-DOCUMENT", "RM-P-SECOND-POLICY", "RM-D-FEED-JSON", "RM-R-FEED", "RM-R-FEED-LOCATION", "RM-F-DECODER-CHECK", "RM-X-TRANSLATED", "RM-X-PROVISIONAL-AUTO", "RM-D-FTS", "RM-D-REGEX-DIALECT"}


def stufe5(n):
    return {"informational": "Info", "low": "niedrig", "medium": "mittel", "high": "hoch", "critical": "kritisch"}.get(n, n or "")


# ---------------------------------------------------------------- Nachbau: zu grosse Decoder teilen

def teile_decoder(out):
    """Decoder ueber der Groessengrenze als Kette aus Eltern- und Kind-Decodern schreiben. Schritte und Reihenfolge bleiben gleich."""
    from rmig.limits import decoder_body_bytes as gross
    zahl = 0; neu_name = {}
    basis = os.path.join(out, "integrations")
    for key in sorted(os.listdir(basis)):
        d = os.path.join(basis, key, "decoders")
        if not os.path.isdir(d): continue
        alle = [json.load(open(os.path.join(d, n), encoding="utf-8")) for n in sorted(os.listdir(d)) if n.endswith(".json")]; fertig = []; geteilt = False
        for x in alle:
            r = x["resource"]
            if gross(r) <= GRENZE_DECODER or len(r.get("normalize") or []) < 2: fertig.append(x); continue
            stamm = re.sub(r"/0$", "", r["name"]); teile = []; schritte = list(r["normalize"]); kopf = {k: v for k, v in r.items() if k != "normalize"}
            while schritte:
                nr = len(teile) + 1
                if nr == 1: k = dict(kopf)
                else:
                    lid = str(uuid.uuid5(uuid.UUID(x["local_id"]), "teil%d" % nr)); meta = dict(r["metadata"]); meta["title"] = "%s-part%d" % (r["metadata"].get("title", key), nr)
                    meta["references"] = ["wazuh4-migration:" + lid]; meta["description"] = "Part %d of %s, split because of the size limit." % (nr, r["name"])
                    k = {"enabled": r.get("enabled", True), "metadata": meta, "name": "%s-part%d/0" % (stamm, nr), "parents": [teile[-1]["resource"]["name"]]}
                platz = GRENZE_DECODER - 3000 - gross(dict(k, normalize=[])); da = []
                while schritte:
                    b = len(json.dumps(schritte[0], ensure_ascii=False).encode()) + 2
                    if da and b > platz: break
                    platz -= b; da.append(schritte.pop(0))
                k["normalize"] = da; teile.append(dict(x, resource=k, local_id=x["local_id"] if nr == 1 else lid))
            neu_name[r["name"]] = teile[-1]["resource"]["name"]; fertig += teile; geteilt = True; zahl += 1
        if geteilt:
            for n in os.listdir(d): os.remove(os.path.join(d, n))
            for i, x in enumerate(fertig, 1): schreib(os.path.join(d, "%02d-%s.json" % (i, x["resource"]["name"].split("/")[1])), json.dumps(x, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    if neu_name:
        for key in os.listdir(basis):
            d = os.path.join(basis, key, "decoders")
            for n in os.listdir(d) if os.path.isdir(d) else ():
                p = os.path.join(d, n); x = json.load(open(p, encoding="utf-8")); r = x["resource"]; alt = r.get("parents") or []
                soll = [neu_name[a] if a in neu_name and not (r["name"].startswith(re.sub(r"/0$", "", a) + "-part")) else a for a in alt]
                if soll != alt: r["parents"] = soll; schreib(p, json.dumps(x, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    return zahl


# ---------------------------------------------------------------- Pruefung am PC

STUFEN5 = {"informational", "low", "medium", "high", "critical"}


def pruefe(out):
    """Prueft jede Regel und jeden Decoder: {local_id: [Fehler]}, {integration: [Fehler]}"""
    from rmig.api.outdir import Out
    from rmig.fields import wcs_fields
    from rmig.limits import decoder_body_bytes as gross
    from rmig.translate import re_dialect
    o = Out(out); wcs = wcs_fields().types; regel, quelle = {}, collections.defaultdict(list); titel = collections.Counter(); decoder = {d.resource["name"] for i in o.integrations for d in i.decoders}
    for i in o.integrations:
        for d in i.decoders:
            if gross(d.resource) > GRENZE_DECODER: quelle[i.key].append("Der Decoder ist größer, als Wazuh 5 erlaubt.")
            for e in d.resource.get("parents") or []:
                if e not in decoder and not e.startswith("decoder/core-") and e != "decoder/core-wazuh-message/0": quelle[i.key].append("Dem Decoder fehlt sein Eltern-Decoder %s." % e)
        for r in i.rules: titel[r.title] += 1
    for i in o.integrations:
        for r in i.rules:
            f = []; x = r.resource; det = x.get("detection") or {}; c = det.get("condition") or ""
            if not r.title: f.append("Der Titel fehlt.")
            if titel[r.title] > 1: f.append("Der Titel ist doppelt.")
            if x.get("level") not in STUFEN5: f.append("Die Stufe ist ungültig.")
            if not (x.get("logsource") or {}).get("product"): f.append("Die Protokollquelle fehlt.")
            if not c: f.append("Die Bedingung fehlt.")
            if len(c) > GRENZE_BEDINGUNG or len(re.findall(r"\b(?:and|or|not)\b", c)) > GRENZE_WORTE: f.append("Die Bedingung ist zu lang für Wazuh 5.")
            if gross(x) > GRENZE_REGEL: f.append("Die Regel ist größer, als Wazuh 5 erlaubt.")
            namen = {k for k in det if k != "condition"}
            for w in set(re.findall(r"[A-Za-z_][\w*]*", c)) - {"and", "or", "not", "of", "them", "all"}:
                if not (w in namen or "*" in w and any(n.startswith(w.rstrip("*")) for n in namen)): f.append("Die Bedingung nennt einen fehlenden Block: %s" % w)
            for b in (det[n] for n in namen):
                for m in b if isinstance(b, list) else [b]:
                    if not isinstance(m, dict): continue
                    for k, v in m.items():
                        feld, *arten = k.split("|")
                        if feld not in wcs: f.append("Das Feld %s kennt Wazuh 5 nicht." % feld)
                        if "re" in arten:
                            for q in v if isinstance(v, list) else [v]:
                                if len(str(q)) > GRENZE_MUSTER: f.append("Ein Suchmuster ist zu lang für Wazuh 5.")
                                elif not musterpruefer(re_dialect, str(q)): f.append("Ein Suchmuster ist für Wazuh 5 ungültig.")
            regel[r.local_id] = sorted(set(f))
    return o, regel, quelle


def musterpruefer(re_dialect, muster):
    try: return re_dialect.valid(muster) not in (False, )
    except Exception: return False


# ---------------------------------------------------------------- Ausgabe

def yaml(x, t=0):
    """Kleiner YAML-Schreiber: Zeichenketten immer in JSON-Schreibweise, das ist gueltiges YAML"""
    e = "  " * t
    def k(s): return s if re.fullmatch(r"[A-Za-z_][\w.|-]*", s) and s.lower() not in ("null", "true", "false", "yes", "no", "on", "off", "y", "n") else json.dumps(s, ensure_ascii=False)
    def w(v): return json.dumps(v, ensure_ascii=False)
    aus = []
    if isinstance(x, dict):
        for a, b in x.items():
            if isinstance(b, (dict, list)) and b: aus += [e + k(a) + ":", yaml(b, t + 1)]
            else: aus.append(e + k(a) + ": " + w(b))
    else:
        for b in x:
            if isinstance(b, (dict, list)) and b: aus += [e + "-", yaml(b, t + 1)]
            else: aus.append(e + "- " + w(b))
    return "\n".join(aus)


REIHE = ("title", "id", "status", "description", "author", "references", "level", "enabled", "logsource", "detection", "tags")


def als_yaml(regel):
    r = regel.resource; m = r.get("metadata") or {}; d = dict(title=m.get("title"), id=regel.local_id, **{k: v for k, v in r.items() if k != "metadata"}); d.update({k: v for k, v in m.items() if k in ("description", "author", "references")})
    det = dict(r.get("detection") or {}); c = det.pop("condition", None); d["detection"] = dict(det, condition=c)
    return yaml({k: d[k] for k in sorted(d, key=lambda k: REIHE.index(k) if k in REIHE else 99)}) + "\n"


def dateiname(s): return re.sub(r'[^\w.-]+', "_", s)[:80].strip("._") or "x"


FARBE = {"gruen": "Fertig", "gelb": "Handarbeit", "rot": "Geht nicht", "grau": "Nicht nötig"}


def bericht(p, info, zeilen, zahl, hinweise):
    h = html.escape; f = {"gruen": "#22c55e", "gelb": "#f5b83d", "rot": "#f0525f", "grau": "#7c8798"}
    t = "".join("<tr><td>%s</td><td><b style='color:%s'>%s</b></td><td>%s</td><td>%s</td><td>%s</td></tr>" % (h(z["nr"]), f[z["status"]], FARBE[z["status"]], h(z["titel"]), h(" ".join(z["gruende"])), h(z["datei"])) for z in zeilen)
    schreib(p, "<!doctype html><html lang=de><meta charset=utf-8><title>Bericht %s</title><style>body{background:#0b0f17;color:#dfe6f1;font:15px/1.5 'Segoe UI',sans-serif;margin:40px auto;max-width:1300px;padding:0 20px}table{border-collapse:collapse;width:100%%}td,th{padding:8px 10px;border-bottom:1px solid #1d2635;text-align:left;vertical-align:top}th{color:#8a97ab;position:sticky;top:0;background:#0b0f17}a{color:#5ea2ff}</style><h1>%s</h1><p><a href='%s'>%s</a></p><p>%s</p>%s<table><tr><th>Nummer<th>Ergebnis<th>Titel<th>Grund oder Hinweis<th>Datei</tr>%s</table></html>" % (
        h(info["repo"]), h(info["besitzer"] + "/" + info["repo"]), h("https://github.com/%s/%s" % (info["besitzer"], info["repo"])), h("https://github.com/%s/%s" % (info["besitzer"], info["repo"])),
        " · ".join("%s: <b>%d</b>" % (FARBE[k], zahl[k]) for k in FARBE), "".join("<p>%s</p>" % h(x) for x in hinweise), t))


LIES = """Wazuh-Regel-Wandler: Ergebnis für %(besitzer)s/%(repo)s

Regeln\\        fertige Regeln, eine YAML-Datei je Regelnummer, zum Ansehen
Paket\\         dasselbe vollständig mit Decodern und Listen, im Format des Wazuh-Werkzeugs rmig 1.3.0
Handarbeit\\    Anleitungen von Wazuh (Englisch) für Regeln, die sich nicht von selbst umwandeln lassen
Bericht.html   alle Regeln mit Ergebnis und Grund
Regeln.csv     dieselbe Liste für Excel

WICHTIG
- "Fertig" heißt: umgewandelt und am PC geprüft (Aufbau, Felder, Suchmuster, Größe, Decoder).
  Ob dein Wazuh-Server die Regel annimmt und ob sie auslöst, zeigt erst ein Test auf einem Server.
- Viele Regeln brauchen ihren Decoder aus dem Paket. Eine einzelne YAML-Datei ohne ihn schlägt dann nie an.
- Wazuh 5 erlaubt ab Werk nur 200 eigene Regeln und 10 eigene Detektoren.
- Es wurde nichts auf einem Server eingespielt.
- Die Rechte an den Regeln liegen beim Autor des Repos.%(lizenz)s
"""


# ---------------------------------------------------------------- Umwandeln

@contextlib.contextmanager
def puls(schritt, text):
    """Sagt waehrend eines langen Schritts jede Sekunde, dass noch gearbeitet wird"""
    aus = threading.Event(); a = time.time()
    def lauf():
        while not aus.wait(1): sag("stand", schritt=schritt, text=text, sekunden=int(time.time() - a))
    sag("stand", schritt=schritt, text=text, sekunden=0); t = threading.Thread(target=lauf, daemon=True); t.start()
    try: yield
    finally: aus.set(); t.join()


def rmig(*args):
    from rmig import cli
    b = io.StringIO()
    with contextlib.redirect_stdout(b), contextlib.redirect_stderr(b): r = cli.main(list(args))
    if r not in (0, 1, None): raise Fehler("Das Wazuh-Werkzeug meldet: " + b.getvalue().strip()[-600:])
    return b.getvalue()


def wandeln(arbeit, stock, ziel, ordner=None, alle=False):
    info = json.load(open(os.path.join(arbeit, "info.json"), encoding="utf-8")); quelle = os.path.join(arbeit, "quelle"); weg = os.path.join(arbeit, "rmig"); shutil.rmtree(weg, ignore_errors=True)
    if ordner is not None:
        wahl = os.path.join(arbeit, "auswahl"); shutil.rmtree(wahl, ignore_errors=True); xml = {f["datei"] for f in info["funde"]}; nimm = {f["datei"] for f in info["funde"] if f["ordner"] in set(ordner)}
        if not any(f["regeln"] for f in info["funde"] if f["datei"] in nimm): raise Fehler("In der Auswahl sind keine Regeln.")
        for d, _, dd in os.walk(quelle):
            for n in dd:
                rel = os.path.relpath(os.path.join(d, n), quelle).replace("\\", "/")
                if rel in xml and rel not in nimm or rel.lower().endswith(".xml") and rel not in xml: continue
                z = os.path.join(wahl, *rel.split("/")); os.makedirs(os.path.dirname(z), exist_ok=True); shutil.copyfile(os.path.join(quelle, rel), z)
        quelle = wahl
    fest = ["--workdir", weg, "--stock-dir", stock]
    with puls("lesen", "Lese Regeln und Decoder"): rmig("scan", "--source", quelle, *fest)
    if alle:
        with puls("planen", "Prüfe, was Wazuh 5 schon kennt"): rmig("plan", *fest)
        p = os.path.join(weg, "decisions.json"); d = json.load(open(p, encoding="utf-8"))
        for x in (d.get("covered") or {}).values(): x["action"] = "migrate"
        schreib(p, json.dumps(d, ensure_ascii=False, indent=2))
    with puls("wandeln", "Wandle Regeln um"): rmig("build", "--source", quelle, *fest)
    out = os.path.join(weg, "out")
    with puls("pruefen", "Prüfe jede Regel"):
        geteilt = teile_decoder(out); o, fehler, quellfehler = pruefe(out)
        plan = json.load(open(os.path.join(weg, "report.json"), encoding="utf-8")); inv = json.load(open(os.path.join(weg, "work", "inventory.json"), encoding="utf-8"))
        da = {(r.source.get("file"), str(r.source.get("id")), r.source.get("line")): r for i in o.integrations for r in i.rules}; zeilen = []
        for it in plan["items"]:
            if it["kind"] != "rule": continue
            nr = it["ref"].split(":", 1)[-1]; r = da.get((it["file"], nr, it["line"])); codes = [c for c in it["codes"] if c["code"] not in STILL]; g = []
            entscheidend = [c for c in codes if c["state"] == it["state"]] if it["state"] != "AUTO" else codes
            for c in entscheidend or codes:
                s = GRUND.get(c["code"]) or c["text"]
                if c["code"] in ("RM-S-NO-EQUIVALENT", "RM-F-UNMAPPED", "RM-F-JSON-PATH", "RM-L-MISSING") and c.get("details"): s += " (" + ", ".join(map(str, c["details"]))[:160] + ")"
                if s not in g: g.append(s)
            if r is not None:
                schlecht = fehler[r.local_id] + sorted(set(quellfehler.get(r.integration, [])))
                status = "rot" if schlecht else "gruen"; g = schlecht or g
            elif any(c["code"] in ("RM-X-INVALID", "RM-X-UNKNOWN-ELEMENT", "RM-S-WIN-DISCARDED") for c in it["codes"]): status = "rot"
            elif it["state"] in ("DECISION", "RECIPE"): status = "gelb"
            else: status = "grau"; g = g or ["Alarmiert nicht selbst und wird nicht gebraucht."]
            zeilen.append(dict(nr=nr, titel=it.get("description") or "(ohne Titel)", datei=it["file"], zeile=it["line"], stufe4=it.get("level"), stufe5=stufe5(r.resource.get("level")) if r else "", status=status, gruende=g, quelle=r.integration if r else "", _r=r))
        for f in inv["files"]:
            for e in f["errors"][:1]: zeilen.append(dict(nr="-", titel="Datei nicht vollständig lesbar", datei=f["path"], zeile=e.get("line"), stufe4=None, stufe5="", status="rot", gruende=["XML-Fehler: %s" % e.get("message")], quelle="", _r=None))
    zahl = {k: sum(z["status"] == k for z in zeilen) for k in FARBE}
    with puls("speichern", "Speichere das Ergebnis"):
        ordnername = dateiname("%s_%s" % (info["besitzer"], info["repo"])) + time.strftime("_%Y-%m-%d_%H%M%S"); ab = os.path.join(ziel, ordnername); os.makedirs(ab)
        weg_ids = {z["_r"].local_id for z in zeilen if z["_r"] is not None and z["status"] == "rot"}
        for z in zeilen:
            if z["_r"] is not None and z["status"] == "gruen": n = "Regeln/%s.yml" % dateiname(z["nr"]); schreib(os.path.join(ab, *n.split("/")), als_yaml(z["_r"])); z["ausgabe"] = n
        shutil.copytree(out, os.path.join(ab, "Paket"), ignore=lambda d, n: [x for x in n if x == "recipes" and os.path.normpath(d) == os.path.normpath(out)])
        for i in o.integrations:       # was die Pruefung nicht besteht, kommt nicht ins Paket
            for r in i.rules:
                if r.local_id in weg_ids: os.remove(os.path.join(ab, "Paket", os.path.relpath(r.file, out)))
        if os.path.isdir(os.path.join(out, "recipes")): shutil.copytree(os.path.join(out, "recipes"), os.path.join(ab, "Handarbeit"))
        for z in zeilen: z.pop("_r")
        hinweise = []; det = len(o.detectors)
        if geteilt: hinweise.append("%d zu große Decoder wurden in kleinere Teile zerlegt, damit sie unter der Größengrenze von Wazuh 5 bleiben." % geteilt if geteilt > 1 else "Ein zu großer Decoder wurde in kleinere Teile zerlegt, damit er unter der Größengrenze von Wazuh 5 bleibt.")
        if zahl["gruen"] > 200: hinweise.append("Wazuh 5 erlaubt ab Werk nur 200 eigene Regeln. Für alle %d musst du die Grenze am Server anheben oder weniger Ordner auswählen." % zahl["gruen"])
        if det > 10: hinweise.append("Wazuh 5 erlaubt ab Werk nur 10 eigene Detektoren, dieses Paket hat %d." % det)
        with open(os.path.join(ab, "Regeln.csv"), "w", encoding="utf-8-sig", newline="") as f:
            c = csv.writer(f, delimiter=";"); c.writerow(["Nummer", "Ergebnis", "Titel", "Stufe Wazuh 4", "Stufe Wazuh 5", "Grund oder Hinweis", "Datei", "Zeile"])
            for z in zeilen: c.writerow([("'" + str(x) if str(x)[:1] in "=+@" or str(x)[:1] == "-" and len(str(x)) > 1 else x) for x in (z["nr"], FARBE[z["status"]], z["titel"], z["stufe4"], z["stufe5"], " ".join(z["gruende"]), z["datei"], z["zeile"])])
        bericht(os.path.join(ab, "Bericht.html"), info, zeilen, zahl, hinweise); liz = os.path.join(arbeit, "lizenz.txt")
        if os.path.exists(liz): shutil.copyfile(liz, os.path.join(ab, "Lizenz des Repos.txt"))
        schreib(os.path.join(ab, "LIESMICH.txt"), LIES % dict(info, lizenz=" Siehe „Lizenz des Repos.txt“." if os.path.exists(liz) else " Im Repo liegt keine Lizenz, also vor dem Weitergeben den Autor fragen."))
        schreib(os.path.join(ab, "ergebnis.json"), json.dumps(dict(repo="%s/%s" % (info["besitzer"], info["repo"]), zahl=zahl, hinweise=hinweise, zeilen=zeilen), ensure_ascii=False))
    sag("ergebnis", ordner=ab, zahl=zahl, hinweise=hinweise, decoder=sum(len(i.decoders) for i in o.integrations), integrationen=len(o.integrations))
    return ab


def main():
    a = argparse.ArgumentParser(); a.add_argument("was", choices=("suchen", "wandeln", "alles"))
    for n in ("url", "arbeit", "stock", "ziel", "ordner"): a.add_argument("--" + n)
    a.add_argument("--alle", action="store_true"); a = a.parse_args(); t = time.time()
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    try:
        if a.was in ("suchen", "alles"): suchen(a.url or "", os.path.abspath(a.arbeit))
        if a.was in ("wandeln", "alles"): wandeln(os.path.abspath(a.arbeit), os.path.abspath(a.stock), os.path.abspath(a.ziel), json.load(open(a.ordner, encoding="utf-8-sig")) if a.ordner else None, a.alle)
        sag("ende", sekunden=round(time.time() - t, 1)); return 0
    except Fehler as f: sag("fehler", text=str(f)); return 1
    except Exception as f:
        import traceback
        sag("fehler", text="Unerwarteter Fehler: %s: %s" % (type(f).__name__, f), einzelheiten=traceback.format_exc()[-3000:]); return 2


if __name__ == "__main__":
    sys.exit(main())
