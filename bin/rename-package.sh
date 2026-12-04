#!/usr/bin/env bash
# Turns the template into a new crate:
#   bash bin/rename-package.sh comments            → comments-for-rust-laravel, CommentsApi, COMMENTS_*
#   bash bin/rename-package.sh opening-hours "Opening Hours"
# The domain is kebab-case without the -for-rust-laravel suffix. The optional second argument
# is the title, when the generated one ("Opening Hours") isn't right.
set -euo pipefail

domain="${1:?usage: bin/rename-package.sh <kebab-domain> [Title]}"
if [[ ! "$domain" =~ ^[a-z][a-z0-9]*(-[a-z0-9]+)*$ ]]; then
    echo "The domain must be kebab-case, such as comments or opening-hours." >&2
    exit 1
fi
if [[ "$domain" == *-for-rust-laravel || "$domain" == *-for-laravel ]]; then
    echo "Give the domain without the -for-rust-laravel suffix." >&2
    exit 1
fi

snake="${domain//-/_}"
upper="$(tr '[:lower:]' '[:upper:]' <<<"$snake")"
studly="$(awk -F- '{for (i = 1; i <= NF; i++) printf "%s%s", toupper(substr($i, 1, 1)), substr($i, 2)}' <<<"$domain")"
title="${2:-$(awk -F- '{for (i = 1; i <= NF; i++) printf "%s%s%s", (i > 1 ? " " : ""), toupper(substr($i, 1, 1)), substr($i, 2)}' <<<"$domain")}"

cd "$(dirname "$0")/.."

files=()
while IFS= read -r -d '' file; do
    files+=("$file")
done < <(git ls-files -z -- ':!bin/rename-package.sh' ':!art/*' ':!LICENSE.md')

for file in "${files[@]}"; do
    perl -pi -e "
        s/package-template/${domain}/g;
        s/package_template/${snake}/g;
        s/PackageTemplate/${studly}/g;
        s/PACKAGE_TEMPLATE/${upper}/g;
        s/Package Template/${title}/g;
    " "$file"
done

rm -f art/hero.png
git rm -q --cached bin/rename-package.sh 2>/dev/null || true
rm -f bin/rename-package.sh
rmdir bin 2>/dev/null || true

echo "Renamed to ${domain}-for-rust-laravel (${studly}, ${upper}_*, \"${title}\")."
echo "Next: describe the crate in Cargo.toml + README, run the gate, then the hero agent."
