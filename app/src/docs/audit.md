# Capture audit

The capture audit is the list of what Greywatch could **not** record, and why. Each entry is a capture failure: a connection, a request or a file operation that Greywatch did not capture, or did not capture in full.

It is not a log of your activity. Connections, requests, file operations and rule decisions (allow and deny) are on the **Activity**, **Files** and **Rules** pages.

The same page also has the record of **changes**: each change to the settings, the profiles, body capture, the file rules and the AI agent list (see "Changes" below).

The audit holds metadata only: time, reason, program, host or path, and a short detail text. It never holds request or response bodies.

## Where to find it

| Place | What it shows |
|---|---|
| **Setup → Capture audit → Capture problems** | The counters for the time range of the app, the samples of each counter, and the export |
| **Setup → Capture audit → Changes** | The changes to the settings, profiles and rules, newest first |
| **Setup → Health** | The counters of the last 24 hours |
| An AI agent (see **AI agents (MCP)**) | The tool `get_capture_audit` reads the same counters and samples |

## How to read it

The table has one row for each combination of kind, reason, app and host, with a count.

- **Count** is the number of failures. Greywatch counts every failure.
- Click a row to see its **samples**. A sample has the time, the program, the host or path, the detail text and a code (for example the TLS alert number).
- Greywatch keeps the first 20 samples of each row in each hour. Thus a problem that repeats very frequently cannot fill the store, and the count can be larger than the number of samples.

A small count is usual. A program that pins its certificates, or a body that is larger than the limit, is not a fault of the installation. Look at the audit when you expect data in the app and it is not there.

## Changes

Greywatch asks you to confirm each change to what it records or keeps (Touch ID or your password). **Setup → Capture audit → Changes** shows what became of each such request.

| Column | Content |
|---|---|
| Time | When the request ended |
| Result | **Applied**, **Refused** or **Failed** |
| Change | What the request changes, in the words of the confirmation prompt, then how it passed |
| Program | Linux: the program that sent the request. Empty on macOS |

| Result | Reason code | Meaning |
|---|---|---|
| Applied | `change_applied` | The change was confirmed and Greywatch applied it. |
| Refused | `change_refused` | You did not confirm the change, the password was wrong, or an AI agent sent the request. Nothing changed. |
| Failed | `change_failed` | The change was confirmed, but Greywatch answered an error and changed nothing. The code is the HTTP status. |

The text after the change says how it passed:

- `confirmed by the user`: you confirmed this request.
- `no prompt: a confirmation of the same program a short time before counts`: a change on the Settings page in the 5 minutes after you confirmed one.

What you can use it for:

- A **Refused** entry that you do not know is a program that tried to change Greywatch. On Linux, the Program column names it.
- An **Applied** entry tells you when a setting, a profile or a rule changed, for example when you find that body capture is off.

Things to know about changes:

- Greywatch keeps an entry for each applied change. For refused and failed requests it keeps the first 20 in each hour, and counts the others.
- The record has the name of the change, not the full content. For a save of the profiles file it has the number of profiles, not the file.
- A request that changes nothing (a Save with the same values), or that Greywatch refuses as incorrect, has no entry.
- A change that an administrator or another program makes directly in the files, not through Greywatch, is not in this record.
- Changes are not in the counters of **Setup → Health**: they are not capture problems.
- The line above the table gives the full numbers of applied, refused and failed requests. The table shows the newest 500 entries of the time range.
- A request of an AI agent to change Greywatch is always refused. It shows as **Refused** with the text `AI request`. It is also in the AI call log.
- Greywatch keeps the change entries for 365 days. This time is fixed: the retention time of the audit and the disk limit do not shorten it, thus a change of these settings cannot delete the change history. If the retention time of the audit is longer than 365 days, the entries stay for that time.
- On Linux, the Program is the program at the time of the request. A program that is made to deceive can still give a wrong name (it can get the connection from a different program), thus use the name as a hint, not as proof.

## Export

On **Setup → Capture audit**, select a day and click **Export (metadata only)**. Greywatch saves the audit of that day to a file and shows the path. Attach this file to a bug report.

## The reasons

The list of reasons is fixed. A reason has the same meaning on each computer and in each version. Some reasons occur only on one system.

### Network (`net`)

| Reason | Meaning |
|---|---|
| `bypass_static` | The host is on the built-in bypass list. The connection is recorded, its content is not. |
| `bypass_learned` | The host is on the learned bypass list: the program refused the Greywatch certificate before. For an AI host, Greywatch tests the program again: 5 minutes after it learned the entry, then after longer times (at most one day), on the first connection after 30 seconds without one. If the program has no such pause for 10 minutes, the test takes the next connection. If the program accepts the certificate, the entry is removed (detail `ended: …`). If it refuses again, only that one connection fails, and the detail shows the number of refused tests and the time of the next one. A program that always refuses thus loses one connection at each test. |
| `no_ca` | A profile wants the bodies, but interception is off (there is no trusted Greywatch certificate authority). |
| `ca_untrusted` | The runtime of the program does not trust the Greywatch certificate authority. |
| `ca_env_conflict` | macOS: Greywatch did not set the certificate variables of the session, because one of them has a different value. |
| `client_alert` | The program sent a TLS alert when it got the Greywatch certificate. The code is the alert number. |
| `upstream_reset_after_hello` | The server closed the connection immediately after the start of the TLS handshake. |
| `client_cert_requested` | The server asked for a client certificate. Greywatch cannot intercept such a connection. |
| `ws_mitm_refused` | The program refused a WebSocket connection under interception. |
| `quic_fallback` | A QUIC (HTTP/3) connection was passed on without capture of its content. |
| `identity_unresolved` | Greywatch did not identify the program in time, thus it did not intercept the connection. |
| `flow_limit` | A user had too many open connections and Greywatch refused new ones. One entry each minute, with the count. |
| `keylog_dropped` | The key-log recording dropped data at a limit. |
| `keylog_no_keys` | The connection was recorded, but its keys did not come to the key log. |
| `keylog_unsupported` | The recorded connection uses TLS 1.2 or an unknown cipher suite. |
| `keylog_error` | The recorded connection did not decrypt. The detail gives the cause. |

### HTTP (`http`)

| Reason | Meaning |
|---|---|
| `body_content_type` | Greywatch did not keep the body, because it does not capture this content type. |
| `body_over_cap` | The body was larger than the limit. Greywatch kept the first part. |
| `no_dissector` | A request to an AI service that Greywatch could not read as a conversation. |
| `dissect_error` | Greywatch tried to read the request as a conversation and failed. |
| `plain_http_stopped` | The reader of an HTTP connection without TLS stopped. Later requests on this connection are not recorded. |

### Files (`fs`)

| Reason | Meaning |
|---|---|
| `es_client_error` | macOS: the file monitor did not start. |
| `es_mute_failed` | macOS: the file monitor could not exclude a path. |
| `es_dropped` | macOS: the system dropped file events. |
| `fanotify_overflow` | Linux: the event queue of the system was full. Events were lost. |
| `bpf_lost` | Linux: the kernel buffer was full. Events were lost. |
| `verdict_failopen` | A file rule was not decided in time, or could not be decided. The access was permitted. |
| `ring_overflow` | The buffer of the file monitor was full. The oldest events were discarded. |
| `drain_dropped` | The app could not take a batch of events from the file monitor. |
| `late_event` | An event came after its program had stopped. |
| `tree_overflow` | Too many programs run at the same time. A program is not tracked. |

### Store (`writer`)

| Reason | Meaning |
|---|---|
| `queue_full` | The queue of the store was full. Records were dropped. |
| `write_failed` | A write to the store failed. |
| `seal_failed` | Greywatch could not encrypt a record, thus it did not write it. |
| `audit_dropped` | The audit buffer was full. Audit entries were lost. |

## Frequent causes

| You see | Usual cause | What you can do |
|---|---|---|
| `client_alert`, `ca_untrusted` or `bypass_learned` for one program | The program has its own list of certificates and does not use the list of the system | Set the certificate variables for the program (for Node.js tools: `NODE_EXTRA_CA_CERTS`), or accept that only its connections are recorded |
| `no_ca` | The Greywatch certificate authority is not installed or not trusted | Make sure that the certificate authority is installed and trusted on this computer |
| `body_over_cap` or `body_content_type` | The body is larger than the limit, or Greywatch does not capture its type | No action. The request is recorded, with the first part of the body or without the body |
| `identity_unresolved` | The program started and connected very quickly | No action if it is rare |
| `fanotify_overflow`, `bpf_lost`, `es_dropped` or `ring_overflow` | Very high file activity (a build, a large copy) | Exclude the noisy folder in a profile (see **Profiles**) |
| `queue_full` or `write_failed` | The disk is slow or full | Make sure that the disk has free space |

## From the command line (Linux)

On Linux, a program of your user can read the audit from the local socket of Greywatch:

```
curl -s --unix-socket /run/greywatch/local-api.sock "http://localhost/v1/audit/counts"
curl -s --unix-socket /run/greywatch/local-api.sock "http://localhost/v1/audit/samples?kind=net&reason=client_alert"
curl -s --unix-socket /run/greywatch/local-api.sock "http://localhost/v1/audit/export?day=2026-12-16"
```

- `counts` gives the counters. `from` sets the start time.
- `samples` gives the sample rows. `kind` and `reason` select one counter. `kind=change` gives the changes.
- `export` gives the audit of one day.

On macOS the socket accepts only the Greywatch app and its helper `greywatch-ai`, thus `curl` gets no answer. Use the app or an AI agent there.

## Things to know

- The audit is in the local store, in one file for each day. The capture problems have their own retention time (30 days, if you did not change it). The changes are kept for 365 days (see "Changes").
- A failure of the audit itself shows as `audit_dropped`.
- The export of a day has the capture problems and the changes of that day.
