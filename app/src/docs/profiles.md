# Profiles

A profile tells Greywatch what to record for a group of programs. You edit profiles in **Setup → Profiles**, as JSON. Click **Save** to apply them. Greywatch asks you to confirm the change first: Touch ID or your password on macOS, your password on Linux. Then the change applies at once and no restart is necessary.

## What Greywatch records without profiles

The built-in **default profile** applies to every program that no profile of yours matches.

| Activity | Recorded by the default profile |
|---|---|
| Network connections | Yes, every connection (host, bytes, times) |
| Request and response bodies | Only for AI services (Settings → Body capture) |
| File changes (create, write, rename, delete) | Yes, every program, every path |
| Reads of sensitive files (SSH and GPG keys, cloud and tool credentials, keychains, browser logins and cookies) | Yes, every program, one row for each read |
| Reads of other files | No. Turn on **Record reads of all files** (Settings → File reads, or **All reads** in Files → Reads) |

Reads are most of the file activity. A busy computer can have millions of reads in a day. Thus reads of ordinary files are off by default.

## When to add a profile

Add a profile when one program (or a small group of programs) needs more, or less, than the default profile records. Examples:

- Keep every file read of an AI agent, but not of the other programs.
- Keep request and response bodies of one program.
- Stop recording a noisy folder or host for one program.
- Set file rules for one program (use the **Rules** page for this, not the JSON).

## How Greywatch finds the profile of a program

1. Greywatch compares the program with your profiles in the order of the file. The first profile that matches gets the program.
2. If no profile of yours matches, the default profile gets it.
3. A program that a profile's program starts (a child process) stays in that profile, unless another profile matches the child itself. Thus a profile for your terminal also covers `cat`, `python` and the other commands that you start in it.

Only one profile records a program. If a program matches two profiles, the first one gets it. The settings of the other profile do not apply.

## The file

```json
{
  "version": 1,
  "profiles": [
    {
      "id": "agent",
      "name": "Claude Code",
      "rules": [{ "path": "/Users/*/.local/share/claude/versions/*" }],
      "fs_reads": true,
      "capture_bodies": true
    }
  ],
  "default_profile": {
    "exclude_paths": ["~/Library/Caches"]
  }
}
```

- `version` is always `1`.
- `profiles` is your list of profiles, in order.
- `default_profile` changes the default profile (see below).
- `max_body_bytes` is the most that Greywatch keeps of one request or response body, for every program: `262144` (256 KiB, the default) to `2097152` (2 MiB). This is the **Maximum body size** in Settings → Body capture. It applies to new connections. With a larger size, Greywatch can lose some requests when many large bodies arrive at the same time. Apps that Greywatch reads through the key log (Settings → Decryption) have fixed limits of their own.
- `sensitive_paths` adds folders or files to the sensitive list.
- `all_programs` holds the file rules for all programs. The **Rules** page writes it.

An empty editor means "no file": the default profile only.

## Profile fields

| Field | Meaning |
|---|---|
| `id` | Required. A short, unique name, for example `agent`. The id `all` is reserved. |
| `name` | The name that the app shows. |
| `rules` | Required. Which programs the profile matches (see "Match rules"). |
| `fs_reads` | `true`: keep the reads of all files by these programs. |
| `capture_bodies` | `true`: keep request and response bodies (the TLS connections are intercepted). |
| `body_hosts` | With `capture_bodies`: keep bodies for these hosts only. |
| `monitor_hosts` | Record only connections to these hosts. Empty means all hosts. |
| `exclude_hosts` | Do not record connections to these hosts. |
| `monitor_paths` | Record only file activity under these paths. Empty means all paths. |
| `exclude_paths` | Do not record file activity under these paths. |
| `fs_rules`, `fs_presets`, `fs_enforcement_mode` | File rules. Set them on the **Rules** page. |

Host entries are a host name (`api.example.com`) or a wildcard for subdomains (`*.example.com`). An exclusion always wins over a `monitor_` entry.

Path entries are absolute (`/opt/data`) or start in your home folder (`~/projects`). They can use `*` (one folder level) and `**` (any number of levels).

## Match rules

Each entry in `rules` describes one program. A profile matches a program when one of its entries matches. In one entry, all the fields must match.

| Field | Matches |
|---|---|
| `path` | The program file, for example `/usr/bin/python3` or `/Applications/Cursor.app/**`. `*` and `**` are allowed. |
| `signing_id` | The code signing id (macOS), for example `com.apple.Terminal`. On Linux: the package that installed the program, when Greywatch can find it. |
| `signing_id_prefix` | The start of a signing id, for example `com.jetbrains.`. |
| `team_id` | The developer team (macOS). |
| `cdhash` | The exact build of the program (macOS: the code hash; Linux: the SHA-256 of the file). |
| `script_glob` | The script that an interpreter runs, for example `**/@google/gemini-cli/**` with `"signing_id": "node"` or a `node` path. |

To find these values, open the program in **Processes**. Its drawer shows the path and the signing data.

Recommendations:

- On macOS, use `signing_id` (and `team_id`). They stay the same when the program updates.
- On Linux, use `path`.
- Use `cdhash` only to pin one exact build: an update changes it.

## The default profile

Change the default profile with `default_profile`:

| Field | Meaning |
|---|---|
| `fs_reads` | `true`: keep the reads of all files by every program that no profile of yours matches. This is the **Record reads of all files** switch. |
| `capture_all_bodies` | `true`: keep bodies for all hosts. This is the **Capture bodies for all hosts** switch. |
| `body_hosts` | More hosts with body capture (added to the AI services). |
| `exclude_apps` | Programs that the default profile does not record (match rules, as in `rules`). |
| `exclude_hosts`, `exclude_paths` | Hosts and paths that the default profile does not record. |
| `disabled` | `true`: turn the default profile off. Then only your profiles record. |

## Examples

### Keep every file read of an AI agent

```json
{
  "version": 1,
  "profiles": [
    {
      "id": "claude",
      "name": "Claude Code",
      "rules": [{ "path": "/Users/*/.local/share/claude/versions/*" }],
      "fs_reads": true
    }
  ]
}
```

The commands that the agent starts (for example `cat` or `grep`) are in the profile too. Their reads are kept.

### Keep the reads of everything that you start in Terminal

```json
{
  "version": 1,
  "profiles": [
    {
      "id": "terminal",
      "name": "Terminal",
      "rules": [{ "signing_id": "com.apple.Terminal" }],
      "fs_reads": true
    }
  ]
}
```

On Linux, use the path of your terminal program, as Processes shows it.

### Keep the bodies of one program, for one host

```json
{
  "version": 1,
  "profiles": [
    {
      "id": "tool",
      "rules": [{ "path": "/usr/local/bin/tool" }],
      "capture_bodies": true,
      "body_hosts": ["api.example.com"]
    }
  ]
}
```

### Stop recording a noisy folder

```json
{
  "version": 1,
  "default_profile": {
    "exclude_paths": ["~/Library/Caches", "~/projects/*/node_modules"]
  }
}
```

### Add a sensitive folder

```json
{
  "version": 1,
  "sensitive_paths": ["~/secrets"]
}
```

Reads under a sensitive path are kept for every program, one row for each read, and are shown in Files → Sensitive. Use a folder or a file path. Wildcards are not allowed here.

Shell history and `.env` files are not on the default sensitive list, because programs read them all the time. Their changes are in Files → Sensitive. To keep their reads too, add them here, for example `"~/.zsh_history"`.

## Things to know

- **A profile of yours replaces the default profile for its programs.** It does not add to the default profile. For example, if the default profile has `fs_reads` and your profile does not, the reads of your profile's programs are not kept. Settings → File reads shows the names of these profiles.
- **Order is important.** Put the more specific profiles first.
- **Reads cost space and CPU.** Turn on `fs_reads` for the programs that you must audit, not for all programs, if possible.
- **Errors.** Greywatch checks the file when you click Save. If the file has an unknown field, a bad pattern or a duplicate id, the save fails and the message tells you where. Nothing changes until the file is correct.
- **Body capture and switches.** The switches in Settings and in the Processes drawer edit this file for you. They keep your other changes.
- **Confirmation.** Every change of this file, of the file rules and of the settings asks for your confirmation, also from the switches. Other programs that run as you cannot change what Greywatch records without it (programs that run as root or as an administrator can). A Save that changes nothing does not ask.
- **Limits.** At most 256 profiles, 1,024 entries in a list, and 1 MB for the file.
