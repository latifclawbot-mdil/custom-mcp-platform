#!/bin/sh
# Pre-deploy volume gate for deploy/docker-compose.consolidation.yml.
#
# Run this on the Docker host (the Coolify server, or the container runtime host
# if it differs) BEFORE the consolidated application's first deploy, with the
# same environment the deploy will use:
#
#   sh deploy/check_volumes.sh /data/coolify/applications/<application-uuid>/.env
#
# or, from outside that directory, pass the file's absolute path.
#
# WHAT IT PROVES
# --------------
#   1. `docker compose config` renders the deployment file with this env file.
#      That is the same interpolation Compose performs during the deploy, so an
#      unset required variable (including either volume name, which the file's
#      `x-volume-guard` section makes required) stops here with Compose's own
#      message instead of at the deploy.
#   2. Both volume names render to the exact values in the env file — not empty,
#      not silently replaced by `<project>_<key>`, which is what Compose does
#      with an empty `name:` and what leaves the container on an empty volume.
#   3. Each name exists as a Docker volume, the two names differ, and the audit
#      volume holds a non-empty `audit.jsonl`.
#
# Exit status: 0 only when all of that holds. Any other outcome prints one line
# naming the problem and exits non-zero. It only reads: it never creates,
# renames, chowns or removes a volume, and it does not start a container.
set -eu

ENV_FILE=${1:-deploy/consolidation.env}
COMPOSE_FILE=${COMPOSE_FILE:-deploy/docker-compose.consolidation.yml}
# Both commands are overridable so the gate can be exercised with a stub, and so
# a host that runs the Compose plugin under another binary can still use it.
DOCKER=${DOCKER:-docker}
COMPOSE=${COMPOSE:-"$DOCKER compose"}

if [ ! -r "$ENV_FILE" ]; then
    echo "FATAL: cannot read env file: $ENV_FILE" >&2
    exit 2
fi
if [ ! -r "$COMPOSE_FILE" ]; then
    echo "FATAL: cannot read compose file: $COMPOSE_FILE" >&2
    exit 2
fi
if ! command -v "${DOCKER%% *}" >/dev/null 2>&1; then
    echo "FATAL: $DOCKER is not on PATH; run this on the Docker host" >&2
    exit 2
fi

# Read a value from the env file without sourcing it: the file holds paths and
# credentials for other variables, and this shell needs two names only. The last
# assignment wins, as in Compose. Quotes are stripped, as Compose strips them.
value_of() {
    sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$ENV_FILE" \
        | tail -n 1 \
        | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//"
}

SECRETS_NAME=$(value_of ZITADEL_SECRETS_VOLUME)
AUDIT_NAME=$(value_of ZITADEL_AUDIT_VOLUME)

status=0

# --- 1 + 2: what Compose actually renders ------------------------------------
# `config` resolves every `${VAR}` exactly as `up` will. Its failure is the
# fail-closed signal for an unset or empty required variable.
RENDERED=$($COMPOSE -f "$COMPOSE_FILE" --env-file "$ENV_FILE" config 2>&1) || {
    echo "FATAL: $COMPOSE config failed; fix the reported variable before deploying:" >&2
    printf '%s\n' "$RENDERED" | tail -n 5 >&2
    exit 1
}

# The rendered volume block, one `name:` per volume key. Compare the rendered
# value with the env value: a difference means Compose fell back to a project
# name (empty `name:`) or the variable resolved to something else.
rendered_name() {
    printf '%s\n' "$RENDERED" \
        | awk -v key="  $1:" '$0 == key {found=1; next} found && /^  [^ ]/ {exit} found && $1 == "name:" {print $2; exit}'
}

check_rendered() {
    label=$1
    key=$2
    expected=$3
    case "$expected" in
        ''|REPLACE_WITH_EXISTING_*)
            echo "FATAL: $label is unset or still a placeholder; Coolify would create an empty volume" >&2
            status=1
            return
            ;;
    esac
    if ! printf '%s' "$expected" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]*$'; then
        echo "FATAL: $label='$expected' is not a valid Docker volume name" >&2
        status=1
        return
    fi
    actual=$(rendered_name "$key")
    if [ "$actual" != "$expected" ]; then
        echo "FATAL: $label renders as '${actual:-<empty>}', not '$expected'; Compose would attach a different volume" >&2
        status=1
        return
    fi
    if $DOCKER volume inspect "$expected" >/dev/null 2>&1; then
        echo "ok: $label -> $expected exists and renders as written"
    else
        echo "FATAL: $label -> $expected does not exist; Coolify would create an EMPTY volume" >&2
        status=1
    fi
}

check_rendered ZITADEL_SECRETS_VOLUME zitadel-secrets "$SECRETS_NAME"
check_rendered ZITADEL_AUDIT_VOLUME zitadel-audit "$AUDIT_NAME"

if [ "$SECRETS_NAME" = "$AUDIT_NAME" ] && [ -n "$SECRETS_NAME" ]; then
    echo "FATAL: secrets and audit volumes resolve to the same name ($SECRETS_NAME)" >&2
    status=1
fi

# --- 3: the audit volume must already hold the record ------------------------
# The audit log only survives if it is already inside the volume. An existing
# volume with no audit record is almost certainly the wrong one, and once the
# deploy has started that mistake is silent: the server accepts writes and starts
# a fresh audit file. So this is a refusal, not a note, unless an operator who
# has never written anything explicitly sets CHECK_AUDIT_CONTENT=0.
if [ "$status" -eq 0 ]; then
    if [ "${CHECK_AUDIT_CONTENT:-1}" = "0" ]; then
        echo "note: audit content probe skipped (CHECK_AUDIT_CONTENT=0)"
    elif $DOCKER run --rm -u 0:0 --entrypoint /bin/sh \
        -v "$AUDIT_NAME:/audit:ro" alpine:3.20 \
        -c 'test -s /audit/audit.jsonl' >/dev/null 2>&1; then
        echo "ok: audit volume contains a non-empty audit.jsonl"
    else
        echo "FATAL: $AUDIT_NAME has no non-empty audit.jsonl;" >&2
        echo "       that is the wrong volume, or one with no history. Set" >&2
        echo "       CHECK_AUDIT_CONTENT=0 only if this deployment never wrote." >&2
        status=1
    fi
fi

if [ "$status" -ne 0 ]; then
    echo "Refusing: fix the variables above and re-run. Nothing was changed." >&2
fi

exit "$status"
