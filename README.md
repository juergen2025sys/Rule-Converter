# rule-converter

Wandelt Wazuh-4-Regeln aus anderen GitHub-Repos von selbst in Regeln für Wazuh 5 um, jeden Montag und nach jeder Änderung an `repos.txt`.

- **Repo hinzufügen:** Adresse als neue Zeile in `repos.txt` eintragen und speichern.
- **Ergebnis:** liegt als Entwurf „Umgewandelte Regeln“ unter Releases, mit Bericht und `ergebnis.zip`. Entwürfe sieht nur, wer in diesem Repo schreiben darf.
- **Eigene Auswahl (freiwillig):** Liegt im Entwurf eine `meins.json`, sucht der Lauf die Regeln heraus, die auf dein System passen und dort noch fehlen. Aufbau siehe `auswahl.py`.
- **Sigma:** Zusätzlich holt jeder Lauf die Regeln von [SigmaHQ](https://github.com/SigmaHQ/sigma) (Windows und Linux, Stufe hoch oder kritisch, keine Versuchsregeln) und schreibt sie für Wazuh 5 um, siehe `sigma_lauf.py`. Sie liegen in `ergebnis.zip` unter `SigmaHQ`.
- **Von Hand starten:** Actions → „Wazuh-Regeln umwandeln“ → Run workflow.

Den Entwurf nicht veröffentlichen: Die Regeln gehören ihren Autoren, und viele Regel-Repos haben keine Lizenz, die das Weitergeben erlaubt.

„Fertig“ heißt: umgewandelt und vom Programm geprüft. Ob ein Wazuh-Server die Regel annimmt, zeigt erst ein Test auf dem Server. Auf einen Server wird nichts eingespielt.

## Lizenz

Die Regeln von SigmaHQ stehen unter der [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Autor und Quelle stehen in jeder umgewandelten Regel.

Dieses Projekt steht unter der GNU AGPL 3.0, siehe `LICENSE`. Es ist kein Projekt von Wazuh Inc.

- `kern/werkzeug.zip`: `rmig` 1.3.0 aus [wazuh/intelligence-data](https://github.com/wazuh/intelligence-data) von Wazuh Inc., AGPL 3.0. Im Dezember 2026 geändert: zu lange Regeln und Suchmuster werden gekürzt, damit sie unter den Grenzen von Wazuh 5 bleiben. Weitere Hinweise in der Datei `NOTICE` im Zip.
- `kern/standardregeln-4.14.12.zip`: Regeln, Decoder und Listen aus [wazuh/wazuh](https://github.com/wazuh/wazuh) v4.14.12, unverändert, GPL 2, siehe `kern/WAZUH-LICENSE.txt`.