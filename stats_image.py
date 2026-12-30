# -*- coding: utf-8 -*-
"""Draws assets/stats.svg with the numbers of the current run."""
COLORS = {"critical": "#ff6b6b", "high": "#ff9f5a", "medium": "#f4cf65", "low": "#58c4f5", "informational": "#8fa3bd"}


def draw(path, total, levels, windows):
    """levels = {level: number of rules}"""
    count = sum(levels.values()); left, width, gap = 380, 532, 3; free = width - gap * (len(levels) - 1); minimum = 6
    parts = {k: max(minimum, free * n / count) for k, n in levels.items()}; biggest = max(parts, key=parts.get); parts[biggest] -= sum(parts.values()) - free
    bars, x = [], left
    for k, w in parts.items(): bars.append('<rect x="%.1f" y="66" width="%.1f" height="30" fill="%s"/>' % (x, w, COLORS[k])); x += w + gap
    column = width / len(levels)
    names = ['<rect x="%.1f" y="124" width="10" height="10" rx="2" fill="%s"/><text x="%.1f" y="156" class="n">%s</text><text x="%.1f" y="178" class="s">%s</text>' % (left + i * column, COLORS[k], left + i * column, format(n, ","), left + i * column, k) for i, (k, n) in enumerate(levels.items())]
    text = "%s rules converted out of %s checked, %s for Windows and %s for Linux" % tuple(format(n, ",") for n in (count, total, windows, count - windows))
    with open(path, "w", encoding="utf-8", newline="\n") as f: f.write("""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 220" role="img" aria-label="%s">
<style>text{font-family:"Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif;fill:#eaf1fa}.s{font-size:15px;fill:#a9bad0}.n{font-size:20px;font-weight:600}</style>
<rect x=".5" y=".5" width="959" height="219" rx="14" fill="#0c1829" stroke="#24364f"/>
<text x="40" y="102" font-size="68" font-weight="700" letter-spacing="-1.5">%s</text>
<text x="42" y="138" font-size="18">rules converted for Wazuh 5</text>
<text x="42" y="164" class="s">%s for Windows, %s for Linux</text>
<text x="42" y="186" class="s">%s SigmaHQ rules checked</text>
<text x="380" y="50" class="s">Rules by level</text>
<clipPath id="c"><rect x="380" y="66" width="532" height="30" rx="7"/></clipPath><g clip-path="url(#c)">%s</g>
%s
</svg>
""" % (text, format(count, ","), format(windows, ","), format(count - windows, ","), format(total, ","), "".join(bars), "\n".join(names)))