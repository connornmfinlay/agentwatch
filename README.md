# agentwatch

Watches Claude Code and Codex on this machine. Every tool call is logged and checked before it runs.
Dangerous calls are blocked, risky ones need your approval, and odd patterns raise a desktop alert.
Python standard library only.

    bin/agentwatch install      # add the hooks (then run /hooks in Codex and trust them)
    bin/agentwatch doctor       # check the hooks work and no session goes unseen
    bin/agentwatch dashboard    # http://127.0.0.1:8737
    bin/agentwatch status       # sessions
    bin/agentwatch findings     # suspicious behaviour
    bin/agentwatch tail         # live tool calls
    bin/agentwatch pause all    # emergency stop; or give a session id
    bin/agentwatch resume all   # terminal only, so agents cannot do it
    bin/agentwatch scan         # run the rules over past sessions
    bin/agentwatch try 'rm -rf ~/x'   # what would the rules say? Nothing is run
    bin/agentwatch rules        # every rule and its action
    bin/agentwatch uninstall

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
  writes and then runs (`python x.py`). Agents run as your user, so a determined one could get round it.
  For hard limits use a container, a separate user, or the agent's own sandbox.
- If the hook itself fails, the call goes ahead, so that a bug cannot lock every agent. `doctor` reports it.
- Commands run inside SSH sessions and cloud agents are not seen beyond the command that starts them.
- Codex does not report its built-in web search to hooks.

The log is `~/.local/state/agentwatch/events.db`, readable only by you. Common secret formats are removed
before storing, but treat it as private.

Tests: `python3 -m unittest discover -s tests`
