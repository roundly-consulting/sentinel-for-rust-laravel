#!/usr/bin/env bash
# Clones the roundly crates this crate depends on by path, next to it, the same layout as
# ~/Code/Packages. A dependency counts when its `path`, read relative to the manifest that
# declares it, is a folder next to the repo (`../<repo>` in the root manifest, `../../<repo>` in
# `macros/Cargo.toml`). Follows the cloned crates' own path dependencies too.
#
# The repos are public, so the clones are anonymous HTTPS: no token, no key, no secret.
# A crate whose roundly dependencies are all on crates.io has no path dependencies, so this
# clones nothing.
set -euo pipefail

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
            git clone --depth 1 "https://github.com/roundly-consulting/${dep}.git" "$dep"
        fi
        queue+=("$dep")
    done < <(siblings "$crate" | sort -u)
done
