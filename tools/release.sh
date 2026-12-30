#!/bin/sh
# A draft release of a tag on Forgejo or on GitHub, with the files the package
# build left in <dir> attached: wisp_<version>_amd64.deb, SHA256SUMS and
# toolchain.txt. Its text is the version's section of CHANGELOG.md, then
# SHA256SUMS, for a comparison with a build elsewhere. The draft is published
# by hand. Run again for the same tag (a re-run job), it replaces the draft's
# attachments and text; a release that is published already is left alone and
# the script fails. Run in the source tree; needs curl and jq.
#
#   TOKEN=<token> sh tools/release.sh <server url> <owner/repo> <tag> <dir>
#
# The server URL names the API: https://github.com GitHub's (api.github.com,
# the attachments to the release's upload_url), any other Forgejo's under
# <server url>/api/v1. RELEASE_API names another API base instead, such as a
# GitHub Enterprise server's https://<host>/api/v3 or a stand-in for a test;
# one that ends in /api/v1 is taken for Forgejo's. The token needs write access
# to the releases: on Forgejo the scope write:repository, on GitHub contents:
# write.
set -eu
[ $# -eq 4 ] || { echo "usage: TOKEN=... $0 <server url> <owner/repo> <tag> <dir>" >&2; exit 2; }
server=$1 repo=$2 tag=$3 dir=$4
: "${TOKEN:?a token with write access to the repository}"
case $server in
https://github.com) base=https://api.github.com ;;
*) base=$server/api/v1 ;;
esac
base=${RELEASE_API:-$base}
case $base in
*/api/v1) forge=forgejo ;;
*) forge=github ;;
esac
api=$base/repos/$repo
version=${tag#v}

# call <method> <url> [curl options]: the API's answer on stdout; an HTTP error fails
call() {
	m=$1 u=$2
	shift 2
	if [ "$forge" = github ]; then
		curl -sS --fail-with-body -X "$m" -H "Authorization: Bearer $TOKEN" \
			-H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28' "$@" "$u"
	else
		curl -sS --fail-with-body -X "$m" -H "Authorization: token $TOKEN" "$@" "$u"
	fi
}

notes=$(awk -v h="## $version" 'index($0, h " (") == 1 || $0 == h { on = 1; next } on && /^## / { exit } on && (seen || NF) { seen = 1; print }' CHANGELOG.md)
[ -n "$notes" ] || { echo "CHANGELOG.md has no section $version" >&2; exit 1; }
body=$(printf '%s\n\nSHA-256, built from the tag by CI:\n\n```\n%s\n```\n' "$notes" "$(cat "$dir/SHA256SUMS")")
files=$(cd "$dir" && ls wisp_*.deb SHA256SUMS toolchain.txt)

# the tag's release: a draft from an earlier run, or a new one
rel=$(call GET "$api/releases?limit=50&per_page=50" | jq -c --arg t "$tag" 'map(select(.tag_name == $t)) | first // empty')
if [ -n "$rel" ]; then
	[ "$(printf '%s' "$rel" | jq -r .draft)" = true ] || { echo "release $tag is published already, not touching it" >&2; exit 1; }
	id=$(printf '%s' "$rel" | jq -r .id)
	for f in $files; do
		for aid in $(printf '%s' "$rel" | jq -r --arg n "$f" '.assets[] | select(.name == $n) | .id'); do
			if [ "$forge" = github ]; then
				call DELETE "$api/releases/assets/$aid" > /dev/null
			else
				call DELETE "$api/releases/$id/assets/$aid" > /dev/null
			fi
		done
	done
	rel=$(jq -n --arg b "$body" '{body: $b}' | call PATCH "$api/releases/$id" -H 'Content-Type: application/json' --data-binary @-)
else
	rel=$(jq -n --arg t "$tag" --arg n "wisp $version" --arg b "$body" '{tag_name: $t, name: $n, body: $b, draft: true, prerelease: false}' |
		call POST "$api/releases" -H 'Content-Type: application/json' --data-binary @-)
fi
id=$(printf '%s' "$rel" | jq -r .id)
for f in $files; do
	if [ "$forge" = github ]; then
		# upload_url is a URI template: .../releases/<id>/assets{?name,label}
		up=$(printf '%s' "$rel" | jq -r .upload_url | sed 's/{.*}$//')
		call POST "$up?name=$f" -H 'Content-Type: application/octet-stream' --data-binary "@$dir/$f" > /dev/null
	else
		call POST "$api/releases/$id/assets?name=$f" -F "attachment=@$dir/$f" > /dev/null
	fi
	echo "attached $f"
done
echo "draft release $tag: $(printf '%s' "$rel" | jq -r '.html_url // empty')"
