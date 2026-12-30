# Rule Converter

[SigmaHQ](https://github.com/SigmaHQ/sigma) detection rules, converted automatically for Wazuh 5.

**[Download the Sigma rules for Wazuh 5](https://github.com/juergen2025sys/Rule-Converter/releases/download/sigma-rules/sigma-rules-wazuh5.zip)** (free, no account needed)

The [release page](https://github.com/juergen2025sys/Rule-Converter/releases/tag/sigma-rules) shows how many rules are included and why others are missing.

## What it does

- Checks SigmaHQ three times a day and updates the download when the rules have changed.
- Converts every Windows and Linux rule that Wazuh 5 can express, at all levels.
- Leaves out a rule instead of guessing. Rules that need a missing field, an unsupported log source or an event correlation are counted with the reason.
- Keeps the author, the link to the original and the license in every rule.

## Use the Sigma rules

The zip contains:

| File | Content |
|---|---|
| `api/*.json` | One rule per file, in the form the Wazuh 5 Content Manager API accepts |
| `rules/*.yml` | The same rules, easier to read |
| `rules.csv` | List with level, log source, title, author and original |
| `README.md` | How to load the rules |
| `LICENSE.md` | Detection Rule License 1.1 |

Start with a few rules, not with all of them. By default, Wazuh 5 allows only 200 custom rules.

## Limits

- "Converted" means that the converter has checked the rule. A sample was accepted by a Wazuh 5.0 server, but most rules have not been tested on real events.
- Rules can cause false alarms. Test them before you connect them to automatic blocking.
- Updates only change the download. Nothing is installed on your server, and your own rules are never touched.

Found a wrong rule? Please [open an issue](https://github.com/juergen2025sys/Rule-Converter/issues) and include the rule title.

## License

The converter is licensed under the GNU AGPL 3.0, see [LICENSE](LICENSE). It is not a project of Wazuh Inc. or SigmaHQ.

- **Sigma rules:** [Detection Rule License 1.1](LICENSE-SIGMA.md). The rules belong to their authors and were modified by this converter.
- **`tools/rmig-1.3.0.zip`:** `rmig` 1.3.0 from [wazuh/intelligence-data](https://github.com/wazuh/intelligence-data) by Wazuh Inc., AGPL 3.0. Changed in December 2026: rules and search patterns that are too long are shortened to stay within the limits of Wazuh 5. See the `NOTICE` file in the zip.