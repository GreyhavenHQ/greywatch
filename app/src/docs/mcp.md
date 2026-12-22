# AI agents (MCP)

An AI agent on this computer can read the data that Greywatch recorded: network connections, file activity, HTTP requests and AI conversations. The agent starts the Greywatch helper `greywatch-ai` as a local MCP server. The agent uses its own model and its own login, thus a Claude or ChatGPT subscription is sufficient and Greywatch needs no API key for it.

The helper talks to the agent through standard input and output. It opens no network port and needs no token. All its tools are read-only.

## Before you start

1. Open **Settings → AI** and turn on **Allow AI access**. Without it the helper answers each call with an instruction to turn it on.
2. Find the path of the helper. **Settings → AI → Connect an agent (MCP)** shows the correct command for this computer, with a copy button. The usual paths are:

| System | Path of the helper |
|---|---|
| macOS | `/Applications/Greywatch.app/Contents/MacOS/greywatch-ai` |
| Linux | `/usr/bin/greywatch-ai` |

The examples below use the macOS path. Use the path of your system.

## Claude Code

Run this command in a terminal:

```
claude mcp add greywatch -- /Applications/Greywatch.app/Contents/MacOS/greywatch-ai mcp
```

- The command adds the server for the current project folder only. Add `--scope user` after `add` to have it in all your projects.
- Start a new Claude Code session. Type `/mcp` to see that `greywatch` is connected.
- To remove it: `claude mcp remove greywatch`.

## Codex (ChatGPT)

Codex is the coding agent of OpenAI. It uses your ChatGPT login. Add these lines to the file `~/.codex/config.toml`:

```
[mcp_servers.greywatch]
command = "/Applications/Greywatch.app/Contents/MacOS/greywatch-ai"
args = ["mcp"]
```

Or run this command, which writes the same lines:

```
codex mcp add greywatch -- /Applications/Greywatch.app/Contents/MacOS/greywatch-ai mcp
```

Start a new Codex session. Type `/mcp` to see the server and its tools.


## Claude Desktop and Cursor

These apps read the servers from a JSON configuration file. Add the `greywatch` entry to its `mcpServers` object:

```
{
  "mcpServers": {
    "greywatch": {
      "command": "/Applications/Greywatch.app/Contents/MacOS/greywatch-ai",
      "args": ["mcp"]
    }
  }
}
```

- Claude Desktop: **Settings → Developer → Edit Config**, then restart the app.
- Cursor: the file `~/.cursor/mcp.json`.

## Try it

Ask the agent a question about this computer, for example:

- "Use greywatch: which hosts did my terminal app connect to today?"
- "Use greywatch: which programs read my SSH keys this week?"

Each call of an agent shows in **Ask → AI call log**, with the name of the agent and the reason that it gave.

## What the agent can read

| Setting | The agent gets |
|---|---|
| **Allow AI access** on | Metadata: hosts, paths, program names, HTTP request lines, sizes, times, and the list of AI conversations |
| **Let AI read content** on also | Request and response bodies and the text of AI conversations. Greywatch must be unlocked for this. |

The agent sends what it reads to its own model. Turn on **Let AI read content** only if you accept that.

## If it does not work

| You see | Cause and correction |
|---|---|
| The agent shows the server as failed or not connected | The path of the helper is wrong, or the entry is a URL. The entry must be a command with the argument `mcp`. Copy the command from Settings → AI again. |
| "Greywatch AI access is off" | Turn on **Settings → AI → Allow AI access**. |
| "Greywatch AI content access is off" | The agent asked for bodies or conversation text. Turn on **Settings → AI → Let AI read content** (the message has an older name for this switch), or ask for metadata only. |
| "Content is locked" | Unlock Greywatch in the app, then ask again. |
| The tools for bodies and conversation text are not in the list | The agent reads the tool list when it starts. Turn on **Let AI read content**, then start a new agent session. |
| "cannot reach the Greywatch API" | Greywatch does not run. Open the Greywatch app. |
