# Traffic export

You can save the HTTP requests of one program, with their headers and bodies, to a file.

## Export the requests of a program

1. If the program is not an AI service client, turn on body capture for it first: open the program in **Processes** and turn on **Capture bodies for this app**. Without it, Greywatch does not record the encrypted requests of the program.
2. Use the program.
3. Open **Activity → HTTP**, set the time range, and type the name of the program in **Program**. You can also filter by host.
4. Click **Export**. Greywatch asks you to unlock it if it is locked.

The export has every request that the filters select, not only the rows that you see. **Rule hits** does not change it.

## The file

The file is `greywatch-traffic-….har` in your Downloads folder. HAR is a JSON format that browsers (the Network tab of the developer tools) and most HTTP tools can open.

- The newest request is first.
- Compressed bodies are decoded. A body that is not text is in base64.
- `_program` and `_session` name the program and its process.
- A body with `_truncated` was longer than the limit. Only its first part is there, and for a request also its end in `_tail`. To keep more, set **Settings → Body capture → Maximum body size** before you record.
- A compressed body that is longer than 8 MiB after decoding also has `_truncated`. Only its first 8 MiB are there.
- Greywatch does not record the values of credential headers (for example `Authorization`, cookies and API keys). They are missing, or `[redacted:…]` is in their place.

**The file is not encrypted.** The bodies can hold personal data, prompts and passwords. Delete the file when you do not need it.

AI agents cannot start an export.
