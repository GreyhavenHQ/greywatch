# Greywatch log streams. Invoke as `just log <recipe>` or `just log::<recipe>`.

# Keep bundle_prefix in sync with the root justfile / project.yml.
bundle_prefix := "co.greywatch"
app := bundle_prefix + ".app"
ne := app + ".ne"

# Stream all greywatch app + extension logs.
all:
    log stream --predicate 'subsystem BEGINSWITH "{{bundle_prefix}}"' --level info

# Stream the endpoint library's lines (category "endpoint"). These log at
# default level, so they also show in `log show` without --info.
endpoint:
    log stream --predicate 'subsystem == "{{app}}" AND category == "endpoint"'

# Stream only per-flow SNI/Host events.
flow:
    log stream --predicate 'subsystem == "{{ne}}" AND category == "flow"' --level info

# Stream verbose per-chunk payload previews (DEBUG builds only).
data:
    log stream --predicate 'subsystem == "{{ne}}" AND category == "data"' --level info
