#!/usr/bin/env bash
# Clones the unpublished roundly crates this crate depends on by path, next to it, the same
# layout as ~/Code/Packages. A dependency counts when its `path`, read relative to the manifest
# that declares it, is a folder next to the repo (`../<repo>` in the root manifest,
# `../../<repo>` in `macros/Cargo.toml`). Follows the cloned crates' own path dependencies too.
#
# Auth, first match wins:
#   PRIVATE_REPOS_TOKEN  a read-only fine-grained token (Contents) for the private repos. Git gets
#                        it as an HTTP header through its environment config, so it is never on
#                        a command line and never written to a clone's .git/config.
#   DEPLOY_KEYS          a JSON object holding a read-only deploy key per repo, DEPLOY_KEY_<REPO>
#                        (<REPO> = repo name upper-cased, dashes as underscores). The workflow
#                        passes only the DEPLOY_KEY_* entries of `toJSON(secrets)`; this script
#                        filters again before it does anything else.
# Both variables are dropped from the environment before git runs. Key files live in a private
# temp folder that is removed on exit, failure included. No secret is ever echoed.
# A crate whose roundly dependencies are all on crates.io has no path dependencies, so this
# clones nothing and needs no secret.
set -euo pipefail

token="${PRIVATE_REPOS_TOKEN:-}"
deploy_keys="$(jq -c 'with_entries(select(.key | startswith("DEPLOY_KEY_")))' <<<"${DEPLOY_KEYS:-{\}}")"
unset PRIVATE_REPOS_TOKEN DEPLOY_KEYS SECRETS

keydir="$(mktemp -d)"
trap 'rm -rf "$keydir"' EXIT

root="$1"

# Resolves a relative path lexically (the folder may not exist yet). Prints nothing for a path
# that climbs above the current folder.
resolve() {
    local part IFS=/
    local -a parts=()
    set -f
    for part in $1; do
        case "$part" in
            '' | .) ;;
            ..)
                if ((${#parts[@]} == 0)); then
                    set +f
                    return 0
                fi
                unset 'parts[${#parts[@]}-1]'
                ;;
            *) parts+=("$part") ;;
        esac
    done
    set +f
    printf '%s\n' "${parts[*]}"
}

# The sibling repos the manifests under a crate's folder point at, one per line.
siblings() {
    local manifest dir value target
    while IFS= read -r -d '' manifest; do
        dir="$(dirname "$manifest")"
        while IFS= read -r value; do
            target="$(resolve "$dir/$value")"
            if [[ "$target" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]]; then
                printf '%s\n' "$target"
            fi
        done < <(grep -oE "(^|[^A-Za-z0-9_-])path[[:space:]]*=[[:space:]]*[\"'][^\"']+[\"']" "$manifest" \
            | sed -E "s/.*path[[:space:]]*=[[:space:]]*[\"']([^\"']+)[\"']$/\1/" || true)
    done < <(find "$1" -name Cargo.toml -not -path '*/target/*' -not -path '*/tests/fixtures/*' \
        -not -path '*/.git/*' -print0)
}

clone() {
    local dep="$1" secret key keyfile

    if [[ -n "$token" ]]; then
        GIT_CONFIG_COUNT=1 \
            GIT_CONFIG_KEY_0="http.https://github.com/.extraheader" \
            GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$token" | base64 | tr -d '\n')" \
            git clone --depth 1 "https://github.com/roundly-consulting/${dep}.git" "$dep"
        return 0
    fi

    secret="DEPLOY_KEY_$(tr '[:lower:]-' '[:upper:]_' <<<"$dep")"
    key="$(jq -r --arg name "$secret" '.[$name] // empty' <<<"$deploy_keys")"
    if [[ -z "$key" ]]; then
        echo "::error::No PRIVATE_REPOS_TOKEN and no $secret secret to clone $dep" >&2
        exit 1
    fi
    keyfile="$keydir/$dep"
    (
        umask 077
        printf '%s\n' "$key" >"$keyfile"
    )
    GIT_SSH_COMMAND="ssh -i \"$keyfile\" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new" \
        git clone --depth 1 "git@github.com:roundly-consulting/${dep}.git" "$dep"
    rm -f "$keyfile"
}

queue=("$root")
seen=" $root "

while ((${#queue[@]})); do
    crate="${queue[0]}"
    queue=("${queue[@]:1}")

    while IFS= read -r dep; do
        [[ "$seen" == *" $dep "* ]] && continue
        seen+="$dep "

        if [[ ! -d "$dep" ]]; then
            echo "Cloning roundly-consulting/$dep"
            clone "$dep"
        fi
        queue+=("$dep")
    done < <(siblings "$crate" | sort -u)
done
