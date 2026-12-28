#!/bin/sh
# A draft release of a tag on a Forgejo instance, with the files the package
# build left in <dir> attached: wisp_<version>_amd64.deb, SHA256SUMS and
# toolchain.txt. Its text is the version's section of CHANGELOG.md, then
# SHA256SUMS, for a comparison with a build elsewhere. The draft is published
# by hand. Run again for the same tag (a re-run job), it replaces the draft's
# attachments and text; a release that is published already is left alone and
# the script fails. Run in the source tree; needs curl and jq.
#
#   TOKEN=<token with write:repository> sh tools/forgejo-release.sh <server url> <owner/repo> <tag> <dir>
set -eu
[ $# -eq 4 ] || { echo "usage: TOKEN=... $0 <server url> <owner/repo> <tag> <dir>" >&2; exit 2; }
server=$1 repo=$2 tag=$3 dir=$4
: "${TOKEN:?a token with write access to the repository}"
api=$server/api/v1/repos/$repo
version=${tag#v}

# call <method> <path> [curl options]: the API's answer on stdout; an HTTP error fails
call() {
	m=$1 p=$2
	shift 2
	curl -sS --fail-with-body -X "$m" -H "Authorization: token $TOKEN" "$@" "$api$p"
}

notes=$(awk -v h="## $version" 'index($0, h " (") == 1 || $0 == h { on = 1; next } on && /^## / { exit } on && (seen || NF) { seen = 1; print }' CHANGELOG.md)
[ -n "$notes" ] || { echo "CHANGELOG.md has no section $version" >&2; exit 1; }
body=$(printf '%s\n\nSHA-256, built from the tag by CI:\n\n```\n%s\n```\n' "$notes" "$(cat "$dir/SHA256SUMS")")
files=$(cd "$dir" && ls wisp_*.deb SHA256SUMS toolchain.txt)

# the tag's release: a draft from an earlier run, or a new one
rel=$(call GET "/releases?limit=50" | jq -c --arg t "$tag" 'map(select(.tag_name == $t)) | first // empty')
if [ -n "$rel" ]; then
	[ "$(printf '%s' "$rel" | jq -r .draft)" = true ] || { echo "release $tag is published already, not touching it" >&2; exit 1; }
	id=$(printf '%s' "$rel" | jq -r .id)
	for f in $files; do
		for aid in $(printf '%s' "$rel" | jq -r --arg n "$f" '.assets[] | select(.name == $n) | .id'); do
			call DELETE "/releases/$id/assets/$aid" > /dev/null
		done
	done
	jq -n --arg b "$body" '{body: $b}' | call PATCH "/releases/$id" -H 'Content-Type: application/json' --data-binary @- > /dev/null
else
	id=$(jq -n --arg t "$tag" --arg n "wisp $version" --arg b "$body" '{tag_name: $t, name: $n, body: $b, draft: true, prerelease: false}' |
		call POST /releases -H 'Content-Type: application/json' --data-binary @- | jq -r .id)
fi
for f in $files; do
	call POST "/releases/$id/assets?name=$f" -F "attachment=@$dir/$f" > /dev/null
	echo "attached $f"
done
echo "draft release $tag: $server/$repo/releases"
