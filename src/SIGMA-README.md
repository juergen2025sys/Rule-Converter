# Sigma rules for Wazuh 5

Converted from https://github.com/SigmaHQ/sigma and https://github.com/magicsword-io/LOLDrivers by https://github.com/juergen2025sys/Rule-Converter

- `api/`: one rule per file, in the form the Wazuh 5 Content Manager API accepts
- `rules/`: the same rules as YAML, easier to read
- `rules.csv`: list with level, log source, title, author and original

## Load a rule

1. Create an integration for the rules in Wazuh 5.
2. In the JSON file, change `logsource.product` to the name of that integration. The files contain `wazuh4-on-windows` or `wazuh4-on-auditd`.
3. Send the rule to the Wazuh indexer. The integration ID comes first, the content of the JSON file goes into `resource`:

   ```
   POST /_plugins/_content_manager/rules
   {"integration": "<integration ID>", "resource": { ... }}
   ```

4. Promote the change from draft to test and from test to custom.
5. Add the rule to a detector for the index `wazuh-events-v5-system-activity`.

## Before you start

- The Windows rules need the matching events. Most of them need Sysmon. The LOLDrivers rules need SHA256 hashes from Sysmon.
- By default, Wazuh 5 allows only 200 custom rules and 10 custom detectors. Start with the critical rules.
- Most rules have not been tested on real events. Expect false alarms and do not connect them to automatic blocking right away.
- Fields that Wazuh 5 does not have were dropped where the rule still works without them. The description of the rule says so.

## License

The rules belong to their authors. The SigmaHQ rules are licensed under the Detection Rule License 1.1, see `LICENSE.md`, the LOLDrivers rules under the Apache License 2.0, see `LICENSE-LOLDRIVERS.md`. They were modified by the converter. Keep the author and the links when you share them.