#!/usr/bin/env bash
# Stops with an explanation when APPLE_SIGNING_IDENTITY is not set. The macOS
# recipes that sign the desktop app for the installed Greywatch run it first.
#
#   need-signing-identity.sh <team id>
set -euo pipefail
[ -z "${APPLE_SIGNING_IDENTITY:-}" ] || exit 0
team=${1:?team id}
cat >&2 <<MSG
APPLE_SIGNING_IDENTITY is not set.

This command signs the desktop app with an Apple Development identity of team
$team. The Greywatch agent accepts the app only with that signature.

  1. List your identities:
       security find-identity -v -p codesigning
  2. Set the variable to the name or the SHA-1 of one of team $team:
       export APPLE_SIGNING_IDENTITY="Apple Development: Your Name (XXXXXXXXXX)"
     Or put the line APPLE_SIGNING_IDENTITY=... in greywall/darwin/.env
     (for the recipes of the repository root and of greywall/darwin).
  3. Run the command again.

If you have no identity of that team: \`just build\` in the repository root
builds the agent and the desktop app without a signature.
MSG
exit 1
