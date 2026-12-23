# Ask PolicyLens

## Start on this computer

1. Sign in at [the local portal](https://127.0.0.1:8834). Choose **Ask** beside a saved audit, or start **New audit → Analyze rules → Ask PolicyLens**.
2. Try **Why skipped?**, **High severity**, **Rule 102 kyu flag hua?** or **Record #2**. Click a numbered result and then **Inspect listed rules** to see the original evidence. Policy IDs can repeat. The record number identifies a single position in the selected report.
3. Local evidence mode handles common questions in English and Hinglish using built-in audit checks. It can explain missing evidence, severity, rule order, logging, counters, expiry and the difference between HA capability and server status. Free-form interpretation requires a model. This chat has no tool to modify a firewall or approve changes.
4. Save the audit to connect an external client. Saving uses your signed-in account. Local questions stay in browser memory and clear on an audit change. Close hides the current conversation. **Clear** resets it.

## Chat inside PolicyLens

Use the HTTPS Docker portal as an administrator. No editor, extension or host installation of Codex is required. Open **Ask PolicyLens → Chat in PolicyLens**. Save the audit if prompted. Saving keeps it in your PolicyLens account. Each question needs separate approval before any audit evidence goes to a model.

- **Sign in with ChatGPT** starts the [official Codex device flow](https://developers.openai.com/codex/app-server/). Click **Open OpenAI sign-in** and enter your code only on https://auth.openai.com/codex/device. If asked, enable device authorization in your ChatGPT security settings. Your plan and workspace must allow Codex. Return here after approval. PolicyLens waits for up to ten minutes and automatically selects **ChatGPT via Codex** on success. Cancel or start over if the code expires.
- **Connect Claude API** accepts a Claude Console API key on a trusted HTTPS installation. Verify the certificate before entering any key. A [Claude subscription](https://code.claude.com/docs/en/legal-and-compliance) does not cover third-party API usage. PolicyLens checks available models with Anthropic and offers a model selector. The API key stays in server memory for the current login. Never paste account credentials into a question.
- Ask in the question field and confirm the destination. Quick questions use local evidence. Select **Local evidence** to pause external requests. **Disconnect** or portal sign-out ends access. Connections last up to 30 minutes per browser login. Changing audits resets the answer source. Signing in alone sends no audit data.

The Compose service named codex runs the pinned app-server in a separate container. It has temporary storage, no published ports and no mount of the portal database. It uses a private socket, a separate temporary home per connection and a new ephemeral thread for each question. The service accepts up to four concurrent sign-ins. The portal sends only the approved question and limited evidence. Any sensitive details you type in a question are included. Disconnecting cannot retract data already sent. For connectivity problems check **docker compose ps** and verify access to OpenAI or Anthropic.

## Optional external chat via MCP

Use **External chat via MCP** to discuss a saved audit in another client. The project files `.codex/config.toml` and `.mcp.json` configure the [Codex MCP client](https://developers.openai.com/codex/mcp/) and [Claude Code MCP client](https://code.claude.com/docs/en/mcp). Approve the local server in your client if needed.

1. Choose **Connect Codex** or **Connect Claude Code**, then **Copy connection request**. If the clipboard is unavailable expand **Show request**.
2. Paste the request into your chosen client. The three-minute request contains a random reference and a call to `connect_policylens`.
3. Confirm the audit number and compare the two codes before choosing **Codes match · Allow access**. Cancel if they differ. The client name comes from its local configuration.
4. Ask questions in that client. Try **Run audit_summary and explain the exclusions in Hinglish.** The read grant covers one saved audit and ends after 30 minutes, disconnection, logout, audit deletion or a portal restart. Viewers have local answers only.

Manual pairing is available through **Enter MCP code manually**. Run `connect_policylens` without arguments and approve only a code you requested.

The five tools are `connect_policylens`, `audit_summary`, `list_records`, `explain_rule` and `ask_policylens`. The bridge targets the HTTPS portal on 127.0.0.1 and defaults to port 8834. It cannot select files or enumerate other audits. It sends no browser cookies to the client. Results contain counts, numeric policy IDs, check codes, review dates, status, evidence categories, limited earlier record references and usage counters. Names, addresses, comments, configuration text and credentials are omitted. Treat this information as confidential. The client can send tool results to its model provider. Disconnecting cannot retract information already received. The host coding client may have other tools and independent project permissions. Keep private exports outside the project and use only the approved MCP tools for an audit.

## Install on a different workstation

After starting the HTTPS Docker portal, run the following PowerShell commands in the project root. They copy the portal's public certificate to the MCP client directory. Keep the private key inside the portal. Refresh the public copy when the portal certificate changes.

```powershell
New-Item -ItemType Directory -Path private-backup -Force | Out-Null
$certificate = docker compose exec -T portal cat /data/server.crt
if ($LASTEXITCODE -ne 0 -or !$certificate) { throw 'Cannot read the public certificate.' }
$certificate | Set-Content -LiteralPath private-backup/portal-public.crt -Encoding ascii
codex mcp get policylens
claude mcp get policylens
```

The client checks the portal identity with that public certificate. For a custom deployment set POLICYLENS_CHAT_CA to the public CA file and POLICYLENS_PORT to the local HTTPS port in the client's launch environment. Use the command for whichever client is installed. If a client starts the bridge outside the project root, set the argument in its project configuration to the absolute path of policylens-mcp.cjs. No Docker socket or installed MCP package is needed by the running bridge.

## Optional server API configuration

Administrators can also configure fixed API connections in a private server environment. Set one or both pairs of variables to add these choices to the answer source menu.

| Provider | Key variable | Model variable |
| --- | --- | --- |
| [OpenAI Responses](https://developers.openai.com/api/reference/resources/responses/methods/create/) | PL_CHAT_OPENAI_KEY | PL_CHAT_OPENAI_MODEL |
| [Anthropic Messages](https://platform.claude.com/docs/en/api/messages/create) | PL_CHAT_ANTHROPIC_KEY | PL_CHAT_ANTHROPIC_MODEL |

Recreate the portal with its existing Compose configuration after setting these variables. A signed-in administrator can select a configured provider on their own saved audit. The browser requests confirmation for every external question. Review the question yourself before sending. It goes to the selected service as typed, together with computed counts, local diagnostic text and up to eight selected record examples. Full chat history and raw audits are omitted. Avoid entering private details, addresses or secrets. Provider fees and data policies apply. Local evidence remains available if the request fails.

## Verification

Run `node chat-test.cjs` with OpenSSL and Node.js 24. Set PLAYWRIGHT_CORE to the local Playwright module for optional Firefox checks. The tests use temporary accounts, an isolated TLS server, a real MCP subprocess and mock provider responses. They do not use a production login.
