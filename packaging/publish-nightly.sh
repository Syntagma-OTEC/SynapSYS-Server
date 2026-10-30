#!/bin/sh
# Puts dist/ on the repository's rolling "nightly" pre-release, in place of
# the last one. Run by .gitea/workflows/nightly.yml after packaging/release.sh;
# needs curl and, in the environment:
#
#   API      the repository's API, e.g. https://git.example.org/api/v1/repos/owner/repo
#   TOKEN    a token that may write releases and tags
#   COMMIT   the commit the release points at
#   VERSION  the version release.sh was given

set -eu
cd "$(dirname "$0")/../dist"

tag=nightly
auth="Authorization: token $TOKEN"

# The id at the start of a Gitea reply, e.g. {"id":12,...}.
first_id() {
    sed -n 's/^{"id":\([0-9]*\).*/\1/p'
}

old=$(curl -fsS -H "$auth" "$API/releases/tags/$tag" 2>/dev/null | first_id || true)
if [ -n "$old" ]; then
    curl -fsS -X DELETE -H "$auth" "$API/releases/$old"
fi
curl -sS -o /dev/null -X DELETE -H "$auth" "$API/tags/$tag" || true

body="Built from $COMMIT on every push to master, replaced by the next one. Not a release: for testing. SHA256SUMS lists every file's hash."
id=$(curl -fsS -X POST -H "$auth" -H "Content-Type: application/json" "$API/releases" \
        -d "{\"tag_name\":\"$tag\",\"target_commitish\":\"$COMMIT\",\"name\":\"Nightly $VERSION\",\"body\":\"$body\",\"prerelease\":true}" \
     | first_id)
if [ -z "$id" ]; then
    echo "publish-nightly.sh: the release was not made." >&2
    exit 1
fi

for file in *.tar.gz SHA256SUMS; do
    curl -fsS -o /dev/null -X POST -H "$auth" \
        -F "attachment=@$file" "$API/releases/$id/assets?name=$file"
    echo "uploaded $file"
done
