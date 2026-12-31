# -*- coding: utf-8 -*-
"""Draws assets/overview.svg: how the rules of SigmaHQ and LOLDrivers flow into the download, with the numbers of the current run."""
import datetime, html, zoneinfo

COLORS = {"critical": "#ff6b6b", "high": "#ff9f5a", "medium": "#f4cf65", "low": "#58c4f5", "informational": "#9db0c8"}
FIELDS = [("Image", "process.executable"), ("CommandLine", "process.command_line"), ("TargetFilename", "file.path"), ("DestinationIp", "destination.ip")]
TOP, HEIGHT = 262, 240             # the stream of all checked rules
LEFT, CARD, CARD_END, RIGHT = 62, 320, 622, 746


def band(x1, a1, b1, x2, a2, b2):
    """Shape of a stream from (x1, a1..b1) to (x2, a2..b2)"""
    m = (x1 + x2) / 2
    return "M%.1f %.1fC%.1f %.1f %.1f %.1f %.1f %.1fV%.1fC%.1f %.1f %.1f %.1f %.1f %.1fZ" % (x1, a1, m, a1, m, a2, x2, a2, b2, m, b2, m, b1, x1, b1)


def german_time(utc):
    """2026-12-30T12:15:30Z -> 30 Dec 2026, 13:15"""
    t = datetime.datetime.strptime(utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).astimezone(zoneinfo.ZoneInfo("Europe/Berlin"))
    return "%d %s" % (t.day, t.strftime("%b %Y, %H:%M"))


def draw(path, total, levels, windows, changed, what):
    """levels = {level: number of rules}"""
    count = sum(levels.values()); n = lambda x: format(x, ","); scale = HEIGHT / total; middle = TOP + count * scale; o = []
    # everything that is read, and the part that is left out
    o.append('<path d="%s" fill="url(#in)"/>' % band(LEFT, TOP, middle, CARD, TOP, middle))
    o.append('<path d="%s" fill="url(#out)"/>' % band(LEFT, middle, TOP + HEIGHT, CARD_END, middle + 42, TOP + HEIGHT + 22))
    o.append('<rect x="48" y="%d" width="14" height="%d" rx="4" fill="#8ddcff"/>' % (TOP, HEIGHT))
    # converted rules, one stream per level
    y, last, below, dots = TOP, None, 236, []
    for i, (level, number) in enumerate(levels.items()):
        h = number * scale; thick = max(h, 3); top = below if last is None else max(below + 14, last + 40 - thick / 2); mid = top + thick / 2; c = COLORS[level]
        o.append('<path d="%s" fill="%s" fill-opacity=".62"/><rect x="%d" y="%.1f" width="10" height="%.1f" rx="%.1f" fill="%s"/>' % (band(CARD_END, y, y + max(h, 1), RIGHT, top, top + thick), c, RIGHT, top, thick, min(3, thick / 2), c))
        o.append('<text x="767" y="%.1f" class="n">%s</text><text x="823" y="%.1f" class="s">%s</text>' % (mid + 7, n(number), mid + 6, level))
        a = y + h / 2; dots.append('<circle r="3.2" fill="#fff" class="d" style="offset-path:path(\'M%d %.1fL%d %.1fL%d %.1fC684 %.1f 684 %.1f %d %.1f\');animation-delay:%.1fs"/>' % (LEFT, a, CARD, a, CARD_END, a, a, mid, RIGHT, mid, -i * 1.3))
        y += h; last, below = mid, top + thick
    card = ['<text x="338" y="%d" class="m" fill="#ffc27a">%s</text><path d="M446 %dh12m-4-4 4 4-4 4" stroke="#6f8bad" stroke-width="1.5" fill="none"/><text x="468" y="%d" class="m" fill="#8ddcff">%s</text>' % (316 + i * 27, a, 312 + i * 27, 316 + i * 27, b) for i, (a, b) in enumerate(FIELDS)]
    label = "Sigma rules for Wazuh 5: %s rules checked, %s converted, %s left out. %s" % (n(total), n(count), n(total - count), ", ".join("%s %s" % (n(x), k) for k, x in levels.items()))
    with open(path, "w", encoding="utf-8", newline="\n") as f: f.write("""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 556" role="img" aria-label="%s">
<style>text{font-family:"Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif}.t{fill:#eef4fb}.s{font-size:15px;fill:#a9bad0}.n{font-size:19px;font-weight:600;fill:#eef4fb}.m{font-family:ui-monospace,Consolas,"SF Mono",Menlo,monospace;font-size:13px}.d{animation:d 6.5s linear infinite}@keyframes d{0%%{offset-distance:0%%;opacity:0}6%%{opacity:.9}94%%{opacity:.9}100%%{offset-distance:100%%;opacity:0}}@media (prefers-reduced-motion:reduce){.d{display:none}}</style>
<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0b1626"/><stop offset="1" stop-color="#11294a"/></linearGradient>
<linearGradient id="in"><stop offset="0" stop-color="#58c4f5" stop-opacity=".5"/><stop offset="1" stop-color="#58c4f5" stop-opacity=".28"/></linearGradient>
<linearGradient id="out"><stop offset="0" stop-color="#8b9db5" stop-opacity=".42"/><stop offset="1" stop-color="#8b9db5" stop-opacity="0"/></linearGradient></defs>
<rect x=".5" y=".5" width="959" height="555" rx="16" fill="url(#bg)" stroke="#24364f"/>
<g transform="translate(46 40)"><path d="M20 0 38 7v14c0 11-7.500 19-18 23C9.500 40 2 32 2 21V7Z" fill="#58c4f5"/><path d="M12 14h16M12 21h16M12 28h9" stroke="#0b1626" stroke-width="3.200" stroke-linecap="round"/></g>
<text x="100" y="69" font-size="20" font-weight="600" class="t">Rule Converter</text>
<text x="46" y="142" font-size="46" font-weight="700" letter-spacing="-1" class="t">Sigma rules <tspan fill="#8ddcff">for Wazuh 5</tspan></text>
<text x="48" y="172" font-size="17" fill="#a9bad0">From SigmaHQ and LOLDrivers, converted three times a day.</text>
<text x="48" y="201" font-size="16" fill="#d5e3f2">Last rule change: <tspan font-weight="600" fill="#eef4fb">%s</tspan> (German time)</text>
<text x="48" y="224" class="s">%s</text>
<text x="912" y="98" font-size="60" font-weight="700" letter-spacing="-1.500" text-anchor="end" class="t">%s</text>
<text x="912" y="126" font-size="17" text-anchor="end" class="t">rules converted</text>
<text x="912" y="150" class="s" text-anchor="end">%s Windows, %s Linux</text>
%s
<rect x="%d" y="246" width="%d" height="174" rx="12" fill="#0b1626" stroke="#2f5f86"/>
<text x="338" y="278" font-size="17" font-weight="600" class="t">Sigma</text><text x="468" y="278" font-size="17" font-weight="600" class="t">Wazuh 5</text>
%s
<text x="84" y="322" font-size="40" font-weight="700" letter-spacing="-1" class="t">%s</text>
<text x="86" y="347" class="s" style="fill:#d5e3f2">rules checked</text>
<text x="84" y="%.1f" class="n">%s left out</text>
<text x="84" y="%.1f" class="s">Other platforms, missing fields or no exact match</text>
</svg>
""" % (label, german_time(changed), html.escape(what), n(count), n(windows), n(count - windows), "\n".join(o + dots), CARD, CARD_END - CARD, "\n".join(card), n(total), middle + 52, n(total - count), middle + 76))