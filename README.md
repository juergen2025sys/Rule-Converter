<h1 align="center"><img src="assets/banner.svg" alt="Rule Converter: Sigma rules for Wazuh 5" width="100%"></h1>

<p align="center">
  <a href="https://github.com/juergen2025sys/Rule-Converter/releases/download/sigma-rules/sigma-rules-wazuh5.zip"><img src="assets/download.svg" alt="Download the rules" height="54"></a>
</p>

<p align="center">
  Free, no account needed. The <a href="https://github.com/juergen2025sys/Rule-Converter/releases/tag/sigma-rules">release page</a> lists why some rules are missing.
</p>

<p align="center"><img src="assets/stats.svg" alt="Number of converted rules by level, also listed on the release page" width="100%"></p>

## How it works

<p align="center"><img src="assets/how-it-works.svg" alt="Fetch the latest rules, convert them, check them, publish the download" width="100%"></p>

This runs three times a day. The converter reads every [SigmaHQ](https://github.com/SigmaHQ/sigma) rule for Windows and Linux, at all levels. Each converted rule keeps its author, its license and the link to the original.

## What is in the zip

| File | Content |
|---|---|
| `api/*.json` | One rule per file, in the form the Wazuh 5 Content Manager API accepts |
| `rules/*.yml` | The same rules, easier to read |
| `rules.csv` | List with level, log source, title, author and original |
| `README.md` | How to load the rules |
| `LICENSE.md` | Detection Rule License 1.1 |

> [!TIP]
> Start with a few rules, not with all of them. By default, Wazuh 5 allows only 200 custom rules.

## Good to know

- "Converted" means that the converter has checked the rule. A sample was accepted by a Wazuh 5.0 server, but most rules have not been tested on real events.
- Rules can cause false alarms. Test them before you connect them to automatic blocking.
- Updates only change the download. Nothing is installed on your server, and your own rules are never touched.

Found a wrong rule? Please [open an issue](https://github.com/juergen2025sys/Rule-Converter/issues) and include the rule title.

## License

The converter is licensed under the GNU AGPL 3.0, see [LICENSE](LICENSE). It is not a project of Wazuh Inc. or SigmaHQ.

- **Sigma rules:** [Detection Rule License 1.1](LICENSE-SIGMA.md). The rules belong to their authors and were modified by this converter.
- **`tools/rmig-1.3.0.zip`:** `rmig` 1.3.0 from [wazuh/intelligence-data](https://github.com/wazuh/intelligence-data) by Wazuh Inc., AGPL 3.0. Changed in December 2026: rules and search patterns that are too long are shortened to stay within the limits of Wazuh 5. See the `NOTICE` file in the zip.
