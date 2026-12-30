# -*- coding: utf-8 -*-
"""Wandelt Regeln von SigmaHQ in Regeln fuer Wazuh 5 um und sucht mit meins.json heraus, was auf ein System passt.

Genommen werden alle Regeln fuer Windows und Linux. Fuer die Auswahl mit meins.json zaehlen nur Stufe hoch und kritisch, Status stable oder test.
Die Feldnamen folgen den Decodern, die Wazuh 5.0 mitbringt. Was sich nicht genau uebertragen laesst, wird nicht
umgewandelt, sondern mit Grund gezaehlt. Zusaetzliche Angaben in meins.json (nur im Release-Entwurf):
  arten  {Datensatz: [Ereignisnummer, ...]}      was am System wirklich ankommt
  worte  {Regelnummer: [Kurzsumme, ...]}         Suchwoerter der vorhandenen Regeln
  nicht  ["sigma <Kennung>", ...]                schon angesehen und nicht gewollt
  drin   {Kennung: Kurzsumme der Erkennung}      schon eingebaut; aendert Sigma die Regel, erscheint sie wieder
"""
import base64, csv, hashlib, io, json, os, re, shutil, sys, urllib.request, uuid, zipfile

QUELLE = "https://codeload.github.com/SigmaHQ/sigma/zip/"; MB = 1 << 20
NAME = "SigmaHQ"            # Ordner in ergebnis/


class Nicht(Exception):
    """Regel laesst sich nicht genau uebertragen; der Text ist der Grund"""


# ---------------------------------------------------------------- Felder (Wazuh 5.0, Decoder windows-* und auditd-syscall)
_P = {"Image": "process.executable", "ProcessId": "process.pid", "ProcessGuid": "process.entity_id"}
_PE = {"OriginalFileName": "process.pe.original_file_name", "Description": "process.pe.description", "Product": "process.pe.product", "Company": "process.pe.company", "FileVersion": "process.pe.file_version"}
_SIG = {"Signature": "file.code_signature.subject_name", "SignatureStatus": "file.code_signature.status", "Signed": "file.code_signature.valid"}
_H_P = {"MD5": "process.hash.md5", "SHA1": "process.hash.sha1", "SHA256": "process.hash.sha256", "IMPHASH": "process.pe.imphash"}
_H_F = {"MD5": "file.hash.md5", "SHA1": "file.hash.sha1", "SHA256": "file.hash.sha256", "IMPHASH": "file.pe.imphash"}
_DATEI = dict(_P, TargetFilename="file.path"); _REG = dict(_P, TargetObject="registry.path", Details="registry.data.strings")
_NETZ = dict(_P, DestinationHostname="destination.domain", DestinationIp="destination.ip", DestinationPort="destination.port", SourceIp="source.ip", SourcePort="source.port", SourceHostname="source.domain", Protocol="network.transport", Initiated="network.direction")
SYSMON = {      # Kategorie: (Ereignisnummern, Felder, Pruefsummen)
    "process_creation": (["1"], dict(_P, CommandLine="process.command_line", ParentImage="process.parent.executable", ParentCommandLine="process.parent.command_line", CurrentDirectory="process.working_directory", ParentUser="process.parent.user.name", **_PE), _H_P),
    "file_change": (["2"], _DATEI, {}), "network_connection": (["3"], _NETZ, {}), "process_termination": (["5"], _P, {}),
    "driver_load": (["6"], dict(_SIG, ImageLoaded="file.path"), _H_F),
    "image_load": (["7"], dict(_P, ImageLoaded="file.path", **_PE, **_SIG), _H_F),
    "create_remote_thread": (["8"], {"SourceImage": "process.executable", "TargetImage": "file.path"}, {}),
    "raw_access_thread": (["9"], dict(_P, Device="file.path"), {}),
    "process_access": (["10"], {"SourceImage": "process.executable", "TargetImage": "file.path", "GrantedAccess": "event.reason"}, {}),
    "file_event": (["11"], _DATEI, {}), "registry_add": (["12 angelegt"], _REG, {}), "registry_delete": (["12"], _REG, {}), "registry_set": (["13"], _REG, {}), "registry_rename": (["14"], _REG, {}),
    "registry_event": (["12", "13", "14"], _REG, {}), "create_stream_hash": (["15"], _DATEI, {}), "pipe_created": (["17", "18"], dict(_P, PipeName="file.name"), {}),
    "wmi_event": (["19", "20", "21"], {}, {}), "dns_query": (["22"], dict(_P, QueryName="dns.question.name"), {}), "file_delete": (["23", "26"], _DATEI, _H_P),
    "process_tampering": (["25"], _P, {}), "file_executable_detected": (["29"], _DATEI, {}),
}
DIENST = {      # Dienst: (Datensatz, Felder)
    "security": ("security", {"ProcessName": "process.executable", "TargetUserName": "user.target.name", "TargetUserSid": "user.target.id", "SubjectUserName": "user.name", "SubjectDomainName": "user.domain", "SubjectUserSid": "user.id", "IpAddress": "source.ip", "WorkstationName": "source.domain"}),
    "windefend": ("defender", {}), "bits-client": ("bits-client", {}), "taskscheduler": ("microsoft-windows-taskscheduler/operational", {}), "firewall-as": ("windows-firewall", {}), "sysmon": ("sysmon", {}),
}
LINUX = {"Image": "process.executable", "CommandLine": "process.command_line", "CurrentDirectory": "process.working_directory"}
ZAHL = {"destination.port", "source.port", "process.pid"}; IP = {"destination.ip", "source.ip"}
NUR_NAME = {"Image", "OriginalFileName", "Description", "Product", "Company", "FileVersion", "Hashes", "Imphash", "md5", "sha1", "sha256"}


# ---------------------------------------------------------------- Muster
# Der Detektor versteht keine Leerzeichen, '/', '\\', '$', '^' und '"' in Mustern. Statt '.' (jedes Zeichen) steht hier eine enge Klasse.
ENG = {" ": "[^!-~]", "\t": "[^!-~]", "\n": "[^!-~]", "\r": "[^!-~]", "\\": "[^!-Z_-~]", "[": "[^!-Z_-~]", "]": "[^!-Z_-~]", "^": "[^!-Z_-~]", "/": "[^!-.0-~]", "$": "[^!-#%-~]", '"': "[^!#-~]"}


def zeichen(c, klein=True):
    if c in ENG: return ENG[c]
    if c.isascii() and c.isdigit() or c in "_:=,;!%'`-": return c
    if c.isalpha():
        a, b = c.upper(), c.lower()
        return "[%s%s]" % (a, b) if klein and a != b and len(a) == len(b) == 1 else c
    if c in ".?+*|{}()#@&<>~": return "[%s]" % c
    if c.isprintable() and not c.isspace(): return c
    raise Nicht("Sonderzeichen im Suchtext")


def text_muster(v):
    """Sigma-Text mit * und ? -> Muster; \\* \\? und \\\\ sind woertlich"""
    aus, i = [], 0
    while i < len(v):
        c = v[i]
        if c == "\\" and v[i + 1:i + 2] in ("*", "?", "\\"): c = v[i + 1]; i += 1; aus.append(zeichen(c))
        elif c == "*": aus.append(".*")
        elif c == "?": aus.append(".")
        else: aus.append(zeichen(c))
        i += 1
    return "".join(aus)


def regex_muster(v, klein):
    from rmig.translate import patterns as P
    if v.startswith("(?i)"): v, klein = v[4:], True
    if not getattr(P, "_eng", None):
        alt = P._sigma_char
        P._sigma_char = lambda c, ci: (ENG[c], True, None) if c in ENG else alt(c, ci); P._eng = True
        for k in ("s", "ps", "t"): P._SIGMA_CLASS[k] = ("[^!-~]", True)
    try: p = P.parse("pcre2", v)
    except Exception: raise Nicht("Suchmuster zu verwickelt")
    aus = []
    for a in p.alts:
        try: m, genau, _ = P._sigma_alt(a, klein or p.ci)
        except Exception: raise Nicht("Suchmuster zu verwickelt")
        if not genau: raise Nicht("Suchmuster zu verwickelt")
        aus.append(m)
    return aus


def windash(v):
    m = re.search(r"(^|[\s\"'])([-/])(?=\w)", v)
    return [v] if not m else [v[:m.start(2)] + c + v[m.end(2):] for c in "-/\u2013\u2014\u2015"]


def b64_versatz(v):
    d = v.encode(); return [base64.b64encode(b" " * i + d)[(0, 2, 3)[i]:(None, -3, -2)[(len(d) + i) % 3]].decode() for i in range(3)]


# ---------------------------------------------------------------- Bedingung: ("sel", {Feld: Wert}), ("and"/"or", [..]), ("not", x), W, F
W, F = ("wahr",), ("falsch",)


def und(l):
    l = [x for x in l if x != W]
    return F if F in l else W if not l else l[0] if len(l) == 1 else ("and", l)


def oder(l):
    l = [x for x in l if x != F]
    return W if W in l else F if not l else l[0] if len(l) == 1 else ("or", l)


def kein(x): return F if x == W else W if x == F else ("not", x)


class Wandler:
    def __init__(self, felder, summen, nummern=False): self.felder, self.summen, self.nummern, self.gesehen, self.fehlt, self.positiv = felder, summen, nummern, set(), set(), set()

    def punkt(self, schluessel, wert, neg):
        feld, *mod = schluessel.split("|"); werte = wert if isinstance(wert, list) else [wert]; alle = "all" in mod; mod = [m for m in mod if m != "all"]
        if not feld: raise Nicht("Sucht im ganzen Text statt in einem Feld")
        if not neg: self.positiv.add(feld)
        if feld == "EventID":
            if not self.nummern or neg or mod: raise Nicht("Ereignisnummer ungewöhnlich benutzt")
            self.gesehen |= {str(x) for x in werte}; return ("sel", {"event.code": [str(x) for x in werte] if len(werte) > 1 else str(werte[0])})
        if feld == "EventType" and self.felder is _REG and not mod and werte == ["SetValue"]: return W
        if feld.lower() in ("hashes", "imphash", "md5", "sha1", "sha256") and self.summen: return self.summe(feld, mod, werte)
        if feld == "User" and mod == ["contains"] and set(map(str, werte)) <= {"AUTHORI", "AUTORI"}: ziel = "user.domain"
        else: ziel = self.felder.get(feld)
        if not ziel:
            self.fehlt.add(feld)
            if neg: raise Nicht("Feld %s gibt es in Wazuh 5 nicht" % feld)
            return F
        teile = [self.wert(ziel, mod, v) for v in werte]
        if alle: return und(teile)
        gleich = {}; rest = []          # gleiche Felder zu einer Liste zusammenfassen
        for t in teile:
            if t[0] == "sel" and len(t[1]) == 1: k, v = next(iter(t[1].items())); gleich.setdefault(k, []).extend(v if isinstance(v, list) else [v])
            else: rest.append(t)
        return oder([("sel", {k: list(dict.fromkeys(v)) if len(set(v)) > 1 else v[0]}) for k, v in gleich.items()] + rest)

    def summe(self, feld, mod, werte):
        aus = {}
        for v in werte:
            m = re.fullmatch(r"(?:(MD5|SHA1|SHA256|IMPHASH)=)?([0-9a-f]{32,64})", str(v), re.I)
            if not m: raise Nicht("Prüfsumme in ungewöhnlicher Form")
            art = (m[1] or (feld if feld.lower() != "hashes" else {32: "MD5", 40: "SHA1", 64: "SHA256"}.get(len(m[2]), "?"))).upper()
            if art not in self.summen: raise Nicht("Prüfsumme in ungewöhnlicher Form")
            aus.setdefault(self.summen[art], []).append(m[2].upper())
        return oder([("sel", {k: v if len(v) > 1 else v[0]}) for k, v in aus.items()])

    def wert(self, ziel, mod, v):
        if ziel == "network.direction":
            if str(v).lower() not in ("true", "false") or mod: raise Nicht("Richtung ungewöhnlich benutzt")
            return ("sel", {ziel: "egress" if str(v).lower() == "true" else "ingress"})
        if v is None or v == "" and not mod: return kein(("sel", {ziel + "|exists": True}))
        if mod == ["exists"]: n = ("sel", {ziel + "|exists": True}); return n if v else kein(n)
        if ziel == "file.code_signature.valid":
            if mod or str(v).lower() not in ("true", "false"): raise Nicht("Signatur ungewöhnlich benutzt")
            return ("sel", {ziel: str(v).lower() == "true"})
        if ziel in IP or ziel in ZAHL:
            if ziel in IP and mod == ["cidr"]: return ("sel", {ziel + "|cidr": str(v)})
            if ziel in IP and mod == ["startswith"] and re.fullmatch(r"(\d{1,3}\.){1,3}", str(v)): n = str(v).count("."); return ("sel", {ziel + "|cidr": "%s/%d" % (".".join((str(v).split(".")[:-1] + ["0"] * 4)[:4]), 8 * n)})
            if mod or not re.fullmatch(r"[0-9a-fA-F.:]+", str(v)): raise Nicht("Adresse oder Port nur als Textstück gesucht")
            return ("sel", {ziel: int(v) if ziel in ZAHL else str(v)})
        if not isinstance(v, (str, int, float)) or isinstance(v, bool): v = str(v).lower()
        v = str(v)
        if mod and mod[0] == "re":
            if set(mod[1:]) - {"i"}: raise Nicht("Suchmuster zu verwickelt")
            m = regex_muster(v, "i" in mod); return self.fertig(ziel, m)
        varianten, eng = [v], False
        if "windash" in mod: varianten = windash(v); mod = [x for x in mod if x != "windash"]
        if mod[:1] == ["base64offset"]: varianten = b64_versatz(v); mod = mod[1:]; eng = True
        if mod not in ([], ["contains"], ["startswith"], ["endswith"]): raise Nicht("Suchart %s wird nicht unterstützt" % "|".join(mod))
        vor, nach = mod[:1] in (["contains"], ["endswith"]), mod[:1] in (["contains"], ["startswith"]); aus = []
        for x in varianten:
            m = "".join(zeichen(c, False) for c in x) if eng else text_muster(x)
            aus.append(re.sub(r"(?:\.\*){2,}", ".*", (".*" if vor else "") + m + (".*" if nach else "")))
        return self.fertig(ziel, aus)

    @staticmethod
    def fertig(ziel, muster):
        from rmig.translate import re_dialect
        for m in muster:
            if len(m) > 950: raise Nicht("Suchtext zu lang")
            if re_dialect.problems(m): raise Nicht("Suchmuster zu verwickelt")
        return ("sel", {ziel + "|re": muster if len(muster) > 1 else muster[0]})

    def block(self, b, neg):
        if isinstance(b, dict): return und([self.punkt(k, v, neg) for k, v in b.items()])
        if isinstance(b, list) and b and all(isinstance(x, dict) for x in b): return oder([self.block(x, neg) for x in b])
        raise Nicht("Sucht im ganzen Text statt in einem Feld")

    def bedingung(self, erk):
        c = erk.get("condition")
        if isinstance(c, list): return oder([self.bedingung(dict(erk, condition=x)) for x in c])
        if not isinstance(c, str) or "|" in c: raise Nicht("Zählt oder verknüpft mehrere Ereignisse")
        t = re.findall(r"\(|\)|[^\s()]+", c); namen = [k for k in erk if k not in ("condition", "timeframe")]; i = 0
        if "timeframe" in erk: raise Nicht("Zählt oder verknüpft mehrere Ereignisse")

        def auswahl(muster):
            if muster == "them": return [n for n in namen if not n.startswith("_")]
            r = re.compile(re.escape(muster).replace(r"\*", ".*") + r"\Z"); l = [n for n in namen if r.match(n)]
            if not l: raise Nicht("Bedingung nicht lesbar")
            return l

        def lies_oder(neg):
            nonlocal i; l = [lies_und(neg)]
            while i < len(t) and t[i].lower() == "or": i += 1; l.append(lies_und(neg))
            return oder(l)

        def lies_und(neg):
            nonlocal i; l = [lies_kein(neg)]
            while i < len(t) and t[i].lower() == "and": i += 1; l.append(lies_kein(neg))
            return und(l)

        def lies_kein(neg):
            nonlocal i
            if i >= len(t): raise Nicht("Bedingung nicht lesbar")
            x = t[i]; i += 1
            if x.lower() == "not": return kein(lies_kein(not neg))
            if x == "(":
                n = lies_oder(neg)
                if i >= len(t) or t[i] != ")": raise Nicht("Bedingung nicht lesbar")
                i += 1; return n
            if x.lower() in ("1", "any", "all") and t[i:i + 1] and t[i].lower() == "of":
                l = [self.block(erk[n], neg) for n in auswahl(t[i + 1])]; i += 2; return (und if x.lower() == "all" else oder)(l)
            if x not in erk: raise Nicht("Bedingung nicht lesbar")
            return self.block(erk[x], neg)
        n = lies_oder(False)
        if i != len(t): raise Nicht("Bedingung nicht lesbar")
        return n


def ordne(y):
    """Datenquelle -> (Integration, Datensatz, Ereignisnummern oder None, Felder, Pruefsummen)"""
    q = y.get("logsource") or {}; k, d = q.get("category"), q.get("service")
    if q.get("product") == "linux":
        if k == "process_creation": return "auditd", "auditd", ["SYSCALL"], LINUX, {}
        raise Nicht("Datenquelle kommt in Wazuh 5 nicht passend an")
    if k in SYSMON and not d: c, f, s = SYSMON[k]; return "windows", "sysmon", c, f, s
    if (k or "").startswith("ps_") or (d or "").startswith("powershell"): raise Nicht("Sucht im PowerShell-Text, das kann Wazuh 5 nur Wort für Wort")
    if d in DIENST and not k: a, f = DIENST[d]; return "windows", a, None, f, {}
    raise Nicht("Datenquelle kommt in Wazuh 5 nicht passend an")


def datum(x):
    m = re.match(r"(\d{4})[-/](\d{2})[-/](\d{2})", str(x)); return "%s-%s-%sT00:00:00Z" % m.groups() if m else "2026-01-01T00:00:00Z"


def wandle(pfad, y):
    """-> dict(id, titel, stufe, art, codes, regel, positiv) oder Nicht"""
    from rmig.translate import sigma as S
    integration, satz, codes, felder, summen = ordne(y); w = Wandler(felder, summen, codes is None)
    n = w.bedingung(y["detection"])
    if n == F: raise Nicht("Feld %s gibt es in Wazuh 5 nicht" % ", ".join(sorted(w.fehlt)))
    if n == W: raise Nicht("Bedingung trifft immer zu")
    fest = {"wazuh.integration.name": integration}
    if integration == "windows": fest["event.dataset"] = satz
    if codes is None:
        if not w.gesehen: raise Nicht("Ohne Ereignisnummer")
        codes = sorted(w.gesehen)
    else: c = [x.split()[0] for x in codes]; fest["event.code"] = c if len(c) > 1 else c[0]
    n = ("and", [("sel", fest), n])
    erk = S.render(n)
    if S._masse(S.simplify(n)) > 1 and S._masse(S._klammern(S.simplify(n))) > 1: raise Nicht("Regel ist zu groß für Wazuh 5")
    kenn = str(y.get("id")); titel = str(y.get("title") or kenn); link = "https://github.com/SigmaHQ/sigma/blob/master/" + pfad
    text = str(y.get("description") or "").strip()[:900]
    if w.fehlt: text += "\nDropped during conversion because Wazuh 5 has no such field: " + ", ".join(sorted(w.fehlt))
    cond = erk.pop("condition")
    regel = {"title": titel, "id": str(uuid.uuid5(uuid.NAMESPACE_URL, "sigma:" + kenn)), "status": "experimental", "description": text, "author": str(y.get("author") or "SigmaHQ"), "references": [link, "Sigma rule " + kenn, "Detection Rule License 1.1: https://github.com/SigmaHQ/Detection-Rule-License"] + [str(x) for x in (y.get("references") or [])[:5]],
             "level": y["level"], "enabled": True, "logsource": {"product": "wazuh4-on-" + integration}, "detection": dict(erk, condition=cond), "tags": ["sigma." + kenn] + [str(x) for x in y.get("tags") or []]}
    return dict(id=kenn, titel=titel, stufe=y["level"], status=y.get("status"), art=satz, codes=codes, regel=regel, positiv=w.positiv, pfad=pfad, datum=datum(y.get("date")), quelle=(y.get("logsource") or {}).get("category") or (y.get("logsource") or {}).get("service"), worte=worte(y["detection"], w.positiv))


# ---------------------------------------------------------------- Woerter zum Vergleich mit vorhandenen Regeln
ALLTAG = set("windows system32 syswow64 program files users software microsoft currentversion local appdata roaming system control services true false currentcontrolset".split())


def woerter(text):
    """Suchwoerter eines Textes; [Pp][Ss] gilt wie ps"""
    text = re.sub(r"\[([A-Za-z])([A-Za-z])\]", lambda m: m[1].lower() if m[1].lower() == m[2].lower() else m[0], text).lower()
    return {x for x in re.findall(r"[a-z0-9_]{4,}", text) if x not in ALLTAG and not x.isdigit()}


def kurz(w): return hashlib.sha1(w.encode()).hexdigest()[:8]


def worte(erk, positiv):
    aus = set()
    def geh(o):
        if isinstance(o, dict): [geh(v) for v in o.values()]
        elif isinstance(o, list): [geh(v) for v in o]
        elif o is not None: aus.update(woerter(str(o)))
    neg = {x for m in re.findall(r"not\s+(?:\(?\s*(?:1|all|any) of\s+)?([\w*]+)", str(erk.get("condition"))) for x in [m]}
    for k, v in erk.items():
        if k in ("condition", "timeframe") or any(re.fullmatch(re.escape(n).replace(r"\*", ".*"), k) for n in neg): continue
        geh(v)
    return aus


# ---------------------------------------------------------------- Lauf
def lade(stand):
    a = urllib.request.Request(QUELLE + stand, headers={"User-Agent": "rule-converter"})
    with urllib.request.urlopen(a, timeout=120) as x: d = x.read(100 * MB + 1)
    if len(d) > 100 * MB: raise ValueError("SigmaHQ ist größer als erwartet")
    return d


def lies(daten):
    import yaml
    with zipfile.ZipFile(io.BytesIO(daten)) as z:
        for n in z.infolist():
            p = n.filename.split("/", 1)[-1]
            if re.fullmatch(r"rules(-emerging-threats|-threat-hunting|-compliance|-dfir)?/.+\.yml", p) and n.file_size < MB:
                try: l = [y for y in yaml.safe_load_all(z.read(n)) if y]
                except yaml.YAMLError: l = []
                yield p, l


STUFEN = ("critical", "high", "medium", "low", "informational")


def alles(daten):
    """-> (fertige, {Grund: Anzahl}, Zahl aller Regeln)"""
    fertig, weg, zahl = [], {}, 0
    def raus(g): weg[g] = weg.get(g, 0) + 1
    for p, l in lies(daten):
        zahl += 1
        if len(l) != 1 or not isinstance(l[0], dict) or not isinstance(l[0].get("detection"), dict): raus("Zählt oder verknüpft mehrere Ereignisse"); continue
        y = l[0]
        if (y.get("logsource") or {}).get("product") not in ("windows", "linux"): raus("Nicht für Windows oder Linux"); continue
        if y.get("level") not in STUFEN: raus("Ohne Stufe"); continue
        if y.get("status") in ("deprecated", "unsupported"): raus("Von Sigma zurückgezogen"); continue
        try: fertig.append(wandle(p, y))
        except Nicht as f: raus(re.sub(r"^Feld .* gibt es in Wazuh 5 nicht$", "Braucht ein Feld, das es in Wazuh 5 nicht gibt", str(f)))
    return fertig, weg, zahl


def summe(r): return hashlib.sha1(json.dumps(r["regel"]["detection"], sort_keys=True).encode()).hexdigest()[:12]


def waehle(fertig, m):
    arten = {k: set(v) for k, v in (m.get("arten") or {}).items()}; nicht = set(m.get("nicht") or []); drin = m.get("drin") or {}; vorhanden = {n: set(w) for n, w in (m.get("worte") or {}).items()}
    neu, aehnlich, weg = [], [], {}
    def raus(g): weg[g] = weg.get(g, 0) + 1
    for r in fertig:
        if r["id"] in drin and drin[r["id"]] == summe(r): raus("Schon eingebaut"); continue
        if r["stufe"] not in ("high", "critical") or r["status"] not in ("stable", "test"): raus("Stufe niedriger als hoch oder Versuchsregel"); continue
        if "sigma " + r["id"] in nicht: raus("Schon angesehen und nicht gewollt"); continue
        if not set(r["codes"]) & arten.get(r["art"], set()): raus("Solche Ereignisse zeichnet dein System nicht auf"); continue
        if r["positiv"] and r["positiv"] <= NUR_NAME: raus("Hängt nur an einem Programmnamen"); continue
        w = {kurz(x) for x in r["worte"]}; best = max(((len(w & v) / len(w), n) for n, v in vorhanden.items()), default=(0, "")) if w else (0, "")
        r["wie"], r["regel_nr"] = best
        r["ersatz"] = r["id"] in drin; (aehnlich if best[0] >= 0.8 and not r["ersatz"] else neu).append(r)
    return neu, aehnlich, weg


def als_yaml(kern, regel): return kern.yaml(regel) + "\n"


# ---------------------------------------------------------------- Public download
ENGLISCH = {
    "Zählt oder verknüpft mehrere Ereignisse": "Counts or correlates several events", "Nicht für Windows oder Linux": "Not for Windows or Linux",
    "Ohne Stufe": "No level", "Von Sigma zurückgezogen": "Deprecated or unsupported by Sigma", "Adresse oder Port nur als Textstück gesucht": "Matches an address or port as a text fragment",
    "Ereignisnummer ungewöhnlich benutzt": "Unusual use of the event ID", "Prüfsumme in ungewöhnlicher Form": "Hash in an unusual form", "Richtung ungewöhnlich benutzt": "Unusual use of the connection direction",
    "Signatur ungewöhnlich benutzt": "Unusual use of the signature", "Sonderzeichen im Suchtext": "Special characters in the search text", "Suchmuster zu verwickelt": "Search pattern too complex",
    "Sucht im ganzen Text statt in einem Feld": "Searches the whole event instead of a field", "Suchtext zu lang": "Search text too long",
    "Braucht ein Feld, das es in Wazuh 5 nicht gibt": "Needs a field that Wazuh 5 does not have", "Datenquelle kommt in Wazuh 5 nicht passend an": "Log source does not reach Wazuh 5 in a usable form",
    "Sucht im PowerShell-Text, das kann Wazuh 5 nur Wort für Wort": "Searches PowerShell script text, which Wazuh 5 only matches word by word", "Bedingung nicht lesbar": "Condition could not be parsed",
    "Bedingung trifft immer zu": "Condition would always match", "Ohne Ereignisnummer": "No event ID", "Regel ist zu groß für Wazuh 5": "Rule is too large for Wazuh 5",
}


def englisch(g):
    m = re.match(r"Suchart (.+) wird nicht unterstützt", g); return "Modifier %s is not supported" % m[1].replace("|", "/") if m else ENGLISCH.get(g, "Other")


def api_form(r):
    """The rule as the Wazuh 5 Content Manager API expects it"""
    g = r["regel"]
    return {"metadata": {"title": g["title"], "author": g["author"][:250], "date": r["datum"], "modified": r["datum"], "description": g["description"], "references": g["references"], "documentation": "", "supports": []},
            "level": g["level"], "status": g["status"], "enabled": True, "logsource": g["logsource"], "detection": g["detection"], "tags": [x for x in g["tags"] if re.fullmatch(r"[a-z0-9_-]+\.[a-z0-9_.-]+", x)]}


def oeffentlich(fertig, weg, zahl, commit, ziel):
    """Writes the public download. Contains nothing but converted SigmaHQ rules, never anything from meins.json."""
    shutil.rmtree(ziel, ignore_errors=True); os.makedirs(ziel); hier = os.path.dirname(os.path.abspath(__file__)); dateien = {}
    for n, q in (("README.md", "SIGMA-README.md"), ("LICENSE.md", "LICENSE-SIGMA.md")):
        with open(os.path.join(hier, q), encoding="utf-8") as f: dateien[n] = f.read()
    tab = io.StringIO(); c = csv.writer(tab, lineterminator="\n"); c.writerow(["level", "log source", "title", "author", "sigma id", "file", "original"])
    for r in sorted(fertig, key=lambda r: (STUFEN.index(r["stufe"]), r["quelle"] or "", r["titel"], r["id"])):
        dateien["rules/" + r["name"]] = r["text"]; dateien["api/" + r["name"][:-4] + ".json"] = json.dumps(api_form(r), ensure_ascii=False, indent=1) + "\n"
        c.writerow(["'" + x if x[:1] in "=+-@" and x else x for x in (r["stufe"], r["quelle"] or "", r["titel"], r["regel"]["author"], r["id"], r["name"], r["regel"]["references"][0])])
    dateien["rules.csv"] = tab.getvalue()
    with zipfile.ZipFile(os.path.join(ziel, "sigma-rules-wazuh5.zip"), "w", zipfile.ZIP_DEFLATED) as a:      # fixed dates: same rules, same file
        for n in sorted(dateien): i = zipfile.ZipInfo("sigma-rules-wazuh5/" + n, (2026, 1, 1, 0, 0, 0)); i.compress_type = zipfile.ZIP_DEFLATED; i.external_attr = 0o644 << 16; a.writestr(i, dateien[n].encode("utf-8"))
    stufen = ", ".join("%d %s" % (sum(r["stufe"] == x for r in fertig), x) for x in STUFEN); win = sum(r["regel"]["logsource"]["product"].endswith("windows") for r in fertig)
    schreib(os.path.join(ziel, "notes.md"), """**[Download sigma-rules-wazuh5.zip](https://github.com/%s/releases/download/sigma-rules/sigma-rules-wazuh5.zip)**

%d detection rules from [SigmaHQ](https://github.com/SigmaHQ/sigma), converted for Wazuh 5 (%s; %d for Windows and %d for Linux). Updated automatically when SigmaHQ changes.

Test the rules before you rely on them. How to use them is explained in the README inside the zip.

Based on SigmaHQ commit [%s](https://github.com/SigmaHQ/sigma/tree/%s). %d rules were checked. Not converted:

| Reason | Rules |
|---|---|
%s

The rules belong to their authors and are licensed under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Each rule names its author and links to the original. They were modified by this converter. This is not a project of SigmaHQ or Wazuh Inc.
""" % (os.environ.get("GITHUB_REPOSITORY") or "juergen2025sys/Rule-Converter", len(fertig), stufen, win, len(fertig) - win, commit[:7], commit, zahl, "\n".join("| %s | %d |" % (englisch(g), n) for g, n in sorted(weg.items(), key=lambda t: -t[1]))))


def lauf(kern, commit, erg, ziel, meins, md, offen):
    """Schreibt ergebnis/SigmaHQ und, wenn es meins.json gibt, neu-fuer-dich/Sigma. -> (oeffentlicher Text, privater Text)"""
    fertig, weg, zahl = alles(lade(commit)); o = os.path.join(erg, NAME); shutil.rmtree(o, ignore_errors=True); os.makedirs(os.path.join(o, "Regeln"))
    if zahl < 1000: raise ValueError("SigmaHQ sieht anders aus als erwartet, nur %d Regeln gefunden" % zahl)
    for r in fertig: r["text"] = als_yaml(kern, r["regel"]); r["name"] = kern.dateiname(r["titel"])[:60] + "-" + r["id"][:8] + ".yml"; schreib(os.path.join(o, "Regeln", r["name"]), r["text"])
    oeffentlich(fertig, weg, zahl, commit, offen)
    kopf = "\n## Sigma\n\n%d Regeln von SigmaHQ geprüft, %d umgewandelt.\n\n" % (zahl, len(fertig)); liste = "\n".join("- %s: %d" % (md(g), n) for g, n in sorted(weg.items(), key=lambda t: -t[1])) + "\n"
    if not (meins and os.path.exists(meins)): return kopf + liste, ""
    with open(meins, encoding="utf-8") as f: m = json.load(f)
    if not m.get("arten"): return kopf + liste, ""
    neu, aehnlich, raus = waehle(fertig, m); merk = os.path.join(erg, "neu-sigma.json"); alt = None
    if os.path.exists(merk):
        with open(merk, encoding="utf-8") as f: alt = json.load(f)
    for r in neu + aehnlich: r["summe"] = summe(r); r["zeichen"] = "🔧 " if r["ersatz"] else "" if alt is None else "🆕 " if r["id"] not in alt else "🔧 " if alt[r["id"]] != r["summe"] else ""
    d = os.path.join(ziel, "Sigma"); shutil.rmtree(d, ignore_errors=True); tab = []
    for name, l in (("neu", neu), ("vermutlich schon da", aehnlich)):
        os.makedirs(os.path.join(d, name))
        for r in sorted(l, key=lambda r: (r["stufe"] != "critical", r["quelle"], r["titel"])):
            schreib(os.path.join(d, name, r["name"]), r["text"]); tab.append([name, r["stufe"], r["quelle"], r["titel"], {"🆕 ": "neu dazu", "🔧 ": "korrigiert"}.get(r["zeichen"], ""), r["regel_nr"] if r["wie"] >= 0.5 else "", "%d %%" % (100 * r["wie"]), r["id"], r["pfad"]])
    with open(os.path.join(d, "Liste-Sigma.csv"), "w", encoding="utf-8-sig", newline="") as f:
        c = csv.writer(f, delimiter=";"); c.writerow(["Gruppe", "Stufe", "Ereignisart", "Titel", "Seit dem letzten Lauf", "Ähnlichste eigene Regel", "Gleiche Suchwörter", "Sigma-Kennung", "Datei"])
        c.writerows([["'" + x if x[:1] in "=+-@" and x else x for x in map(str, z)] for z in tab])
    schreib(merk, json.dumps({r["id"]: r["summe"] for r in neu + aehnlich}, sort_keys=True))
    gruppen = {}
    for r in neu: gruppen.setdefault(r["quelle"], []).append(r)
    p = ["\n## Neu für dich – Sigma: %d Regeln\n\nDie Dateien dazu liegen in neu-fuer-dich.zip im Ordner Sigma.%s Noch nicht an deinen Ereignissen durchgerechnet.\n" % (len(neu), "" if alt is None else " Seit dem letzten Lauf: %d dazugekommen (🆕), %d von Sigma korrigiert (🔧, auch schon eingebaute)." % tuple(sum(r["zeichen"] == x for r in neu) for x in ("🆕 ", "🔧 "))),
         "- Vermutlich schon da (eine eigene Regel hat fast dieselben Suchwörter): %d" % len(aehnlich)] + ["- %s: %d" % (g, n) for g, n in sorted(raus.items(), key=lambda t: -t[1])]
    for g, l in sorted(gruppen.items(), key=lambda t: -len(t[1])):
        p.append("\n<details><summary>%s: %d</summary>\n" % (md(g), len(l))); p += ["- %s%s (%s)" % (r["zeichen"], md(r["titel"]), md(r["stufe"])) for r in l]; p.append("\n</details>")
    p = "\n".join(p) + "\n"
    return kopf + liste, p if len(p) < 65000 else ohne_liste(p)


def ohne_liste(p): return p[:p.find("\n<details>")] + "\nDie Liste ist zu lang für diese Seite, siehe Liste-Sigma.csv.\n" if "\n<details>" in p else p


def schreib(p, t):
    with open(p, "w", encoding="utf-8", newline="\n") as f: f.write(t)
