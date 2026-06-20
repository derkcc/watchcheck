# Contributing to watchcheck

The most valuable contribution is **signatures** — especially for Chinese
enterprise monitoring tools on macOS, which is the gap this project exists to fill.

## Adding a signature

1. **Collect the evidence.** Ask your MCP client to run `raw_inventory`, or run
   the read-only commands yourself:

   ```bash
   ps -axo pid,user,comm,args
   ls /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents
   systemextensionsctl list
   kextstat -l
   profiles status -type enrollment
   security find-certificate -a /Library/Keychains/System.keychain | grep '"labl"'
   ```

2. **Identify the unique artifact(s).** A good signature token is *specific*:
   - process binary name or install path (e.g. `acnvmagent`, `opt/<vendor>/agent`)
   - launchd label (e.g. `com.vendor.agent`)
   - bundle id / kext id (e.g. `com.crowdstrike`)
   - certificate common name (e.g. `Acme Corp Root CA`)

3. **Avoid over-broad tokens.** Tokens are matched on word boundaries, but still
   avoid generic words that collide with unrelated software or usernames.
   - ❌ short generic words: `agent`, `service`, `monitor`, `helper`, `daemon`, or a
     vendor's short name that doubles as a common path/username segment
   - ✅ `com.vendor.product`, `acnvmagent`, `/opt/vendor/agent`

4. **Add an entry** to [`src/watchcheck/data/signatures.yaml`](src/watchcheck/data/signatures.yaml)
   following the schema and the **honesty rules** at the top of that file.

5. **Be honest about confidence and verification.**
   - `verified: true` only if you confirmed it on a real machine.
   - `confidence`: how sure you are the token identifies *this* vendor.
   - `capabilities`: what the software *can* do per vendor docs — never a claim
     that it is doing it to a specific user right now.

6. **Run the tests** and open a PR:

   ```bash
   uv pip install -e . && uv run pytest -q
   ```

## Principles (please don't break these)

- **Read-only, always.** No collector may modify the system.
- **No content surveillance.** We identify software and describe capabilities.
  We never claim to read the *content* of data being transferred.
- **Explainable, not magic.** Every detection must carry the evidence that
  produced it.
- **No alarmism.** Calm, factual tone. This is a transparency tool, not FUD.

## Code

- Python 3.10+, standard library + `mcp` + `pyyaml` only. Keep dependencies minimal.
- New collectors for Windows/Linux are very welcome — mirror the `collectors.py`
  pattern (graceful degradation, read-only, normalized output).
