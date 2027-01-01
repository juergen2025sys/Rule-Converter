<p align="center"><img src="assets/overview.svg" alt="Sigma rules for Wazuh 5: how many rules come from SigmaHQ, LOLDrivers and the community, and how many are left out" width="100%"></p>

**[Download the Sigma rules for Wazuh 5](https://github.com/juergen2025sys/Rule-Converter/releases/download/sigma-rules/sigma-rules-wazuh5.zip)** (free, no account needed). The [release page](https://github.com/juergen2025sys/Rule-Converter/releases/tag/sigma-rules) lists why some rules are missing.

## How it works

1. **Fetch:** three times a day the converter reads every [SigmaHQ](https://github.com/SigmaHQ/sigma) rule for Windows and Linux, at all levels, and the driver lists of [LOLDrivers](https://github.com/magicsword-io/LOLDrivers).
2. **Convert:** field names and search patterns are translated for Wazuh 5.
3. **Check:** a rule that cannot be converted exactly is left out and counted with the reason.
4. **Publish:** the download is updated when rules have changed.

Each converted rule keeps its author, its license and the link to the original.

## What is in the zip

| File | Content |
|---|---|
| `api/*.json` | One rule per file, in the form the Wazuh 5 Content Manager API accepts |
| `rules/*.yml` | The same rules, easier to read |
| `rules.csv` | List with level, log source, title, author and original |
| `README.md` | How to load the rules |
| `LICENSE.md` | Detection Rule License 1.1, for the SigmaHQ rules |
| `LICENSE-LOLDRIVERS.md` | Apache License 2.0, for the LOLDrivers rules |

> [!TIP]
> Start with a few rules, not with all of them. By default, Wazuh 5 allows only 200 custom rules.

## Community rules

There are four more downloads with rules that SigmaHQ does not have. Pick the ones that fit your computers:

| Download | For |
|---|---|
| **[Windows](https://github.com/juergen2025sys/Rule-Converter/releases/download/community-rules/community-rules-wazuh5.zip)** | Windows PCs |
| **[Windows, last 6 months](https://github.com/juergen2025sys/Rule-Converter/releases/download/community-rules/community-rules-recent-wazuh5.zip)** | Windows PCs, only rules that were written or changed in the last 6 months. They are also in the Windows list, so use only one of the two |
| **[Windows Server](https://github.com/juergen2025sys/Rule-Converter/releases/download/community-rules/community-rules-server-wazuh5.zip)** | Windows servers, for example Active Directory, Exchange and IIS. Use it together with the Windows list |
| **[Linux](https://github.com/juergen2025sys/Rule-Converter/releases/download/community-rules/community-rules-linux-wazuh5.zip)** | Linux servers and PCs. The rules look at started programs, so auditd has to record them |

The [release page](https://github.com/juergen2025sys/Rule-Converter/releases/tag/community-rules) shows how many rules are in each list. Three times a day the converter reads the known collections again, and once a day it searches GitHub for new ones. Every rule goes through its own filter:

- only level high and critical
- no copies, and no rules that detect the same thing as a SigmaHQ rule
- no rules that match normal activity, and no plain address lists
- only rules with a license that allows passing them on
- a rule must stay unchanged for a day before it is added

Nobody has reviewed these rules by hand. Only use them for alerts, never for automatic blocking.

<sub>The rules belong to their authors. Author, source and license are in each rule, the license texts are in the zip.</sub>

## Good to know

- The LOLDrivers rules detect vulnerable and malicious drivers by their SHA256 hash. Sysmon has to record SHA256. Some of these drivers also belong to normal programs, for example hardware tools.
- "Converted" means that the converter has checked the rule. A sample was accepted by a Wazuh 5.0 server, but most rules have not been tested on real events.
- Rules can cause false alarms. Test them before you connect them to automatic blocking.
- Updates only change the download. Nothing is installed on your server, and your own rules are never touched.

Found a wrong rule? Please [open an issue](https://github.com/juergen2025sys/Rule-Converter/issues) and include the rule title.

## License

The converter is licensed under the GNU AGPL 3.0, see [LICENSE](LICENSE). It is not a project of Wazuh Inc., SigmaHQ or LOLDrivers.

- **Sigma rules:** [Detection Rule License 1.1](licenses/LICENSE-SIGMA.md). The rules belong to their authors and were modified by this converter.
- **LOLDrivers lists:** [Apache License 2.0](licenses/LICENSE-LOLDRIVERS.md). Changed by this converter: only the SHA256 hashes are used, spread over several rules.
- **`tools/rmig-1.3.0.zip`:** `rmig` 1.3.0 from [wazuh/intelligence-data](https://github.com/wazuh/intelligence-data) by Wazuh Inc., AGPL 3.0. Changed in December 2026: rules and search patterns that are too long are shortened to stay within the limits of Wazuh 5. See the `NOTICE` file in the zip.
