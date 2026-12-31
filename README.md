# agentwatch

[![CI](https://github.com/connornmfinlay/agentwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/connornmfinlay/agentwatch/actions/workflows/ci.yml) [![Security scan](https://github.com/connornmfinlay/agentwatch/actions/workflows/codeql.yml/badge.svg)](https://github.com/connornmfinlay/agentwatch/actions/workflows/codeql.yml)

Watches Claude Code and Codex on this machine. Every tool call is logged and checked before it runs.
Dangerous calls are blocked, risky ones need your approval, and odd patterns raise a desktop alert.
Linux and Python 3.12 or newer. No other dependencies.

![The agentwatch app](docs/images/overview.png)

**[Try the live demo](https://connornmfinlay.github.io/projects/#agentwatch)**, with made-up sessions.

## How it works

![How agentwatch works](docs/how-it-works.svg)

## Use it

    bin/agentwatch install      # add the hooks (then run /hooks in Codex and trust them)
    bin/agentwatch doctor       # check the hooks work and no session goes unseen
    bin/agentwatch gui          # open the app (--add-to-menu puts it in your app menu)
    bin/agentwatch status       # sessions
    bin/agentwatch findings     # suspicious behaviour
    bin/agentwatch tail         # live tool calls
    bin/agentwatch pause all    # emergency stop; or give a session id
    bin/agentwatch resume all   # terminal only, so agents cannot do it
    bin/agentwatch scan         # run the rules over past sessions
    bin/agentwatch try 'rm -rf ~/x'   # what would the rules say? Nothing is run
    bin/agentwatch rules        # every rule and its action
    bin/agentwatch export       # send findings to your monitoring systems
    bin/agentwatch check        # check plugin for Nagios, Icinga, Checkmk
    bin/agentwatch uninstall    # remove the hooks (--all also deletes the log, policy, menu entry and backups)

![Findings](docs/images/findings.png)

## Monitoring systems

Prometheus, Grafana, OpenTelemetry, Loki, Elasticsearch, Splunk, Datadog, Wazuh, Zabbix, Nagios, Icinga, Checkmk,
InfluxDB, StatsD, Slack, PagerDuty, and any SIEM that reads syslog, CEF or JSON. Setup, and which were tested against
the real thing: [docs/integrations.md](docs/integrations.md).

## Remove it

    bin/agentwatch uninstall --all

Then delete this folder. Your other hooks and settings are left as they were. To stop it for a while without removing it, set
`mode = "observe"` in the policy, or run `uninstall` and `install` again later. If the folder is deleted first, the hooks left
behind do nothing.

## Actions

| Action | Effect |
|---|---|
| log | recorded only |
| alert | recorded; high and critical ones also notify the desktop |
| ask | the agent must get your approval. Codex, and runs with nobody to ask, are blocked instead |
| deny | blocked. Three blocks in 10 minutes pause the agent |

Change them in `~/.config/agentwatch/policy.toml`, which also takes exceptions and your own rules.
Set `mode = "observe"` to record without blocking. A pause always blocks.

## Limits

- This is a guardrail, not a sandbox. It reads commands; it cannot see inside a script or program the agent
  writes and then runs (`python x.py`). Commands hidden with base64 and similar need your
  approval, but someone set on it can find other ways to hide one. Agents run as your user, so a determined one could get round it.
  For hard limits use a container, a separate user, or the agent's own sandbox.
- If the hook itself fails, the call goes ahead, so that a bug cannot lock every agent. `doctor` reports it.
- Commands run inside SSH sessions and cloud agents are not seen beyond the command that starts them.
- Codex does not report its built-in web search to hooks.

The log is `~/.local/state/agentwatch/events.db`, readable only by you. Common secret formats are removed
before storing, but treat it as private.

## Licence

[MIT](LICENSE). Free to use, change and share.

## Development

Tests: `python3 -m unittest discover -s tests`

After changing the app, run `tools/build_docs.py` to update the demo and diagram.

## Related projects

- [zap-testing-env](https://github.com/connornmfinlay/zap-testing-env): one-command web security lab
- [htb-alt](https://github.com/connornmfinlay/htb-alt): self-hosted pentest range
- [Portfolio](https://connornmfinlay.github.io/) and [CV](https://connornmfinlay.github.io/cv/)
