#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# gaudit-wiki-help on small wikis the test makes: a good one gives each page
# and its digest; a link to a page that is not there, a link out that is not
# http or https, and a plugin's page not reached from the plugin's own stop
# the build.
# Usage: test_wiki_help.sh <gaudit-wiki-help>
tool=$1
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
status=0

fail() { echo "wiki-help: $*" >&2; status=1; }

make_wiki() {
    rm -rf "$dir/wiki" "$dir/out"
    mkdir -p "$dir/wiki"
    printf '## Start\n\nSee [[The plugin|Plug]] and [a site](https://example.org/x "t").\n' > "$dir/wiki/Home.md"
    printf 'The plugin. [[Its part|Plug-Part]].\n\n| A | B |\n|---|---|\n| `x|y` | **b** |\n\n```\nsudo true\n```\n' > "$dir/wiki/Plug.md"
    printf -- '- one\n  - two "quoted"\n1. first\n' > "$dir/wiki/Plug-Part.md"
    printf 'not a page\n' > "$dir/wiki/_Sidebar.md"
}

make_wiki
if ! "$tool" "$dir/wiki" "$dir/out" en abc1234 2026-12-18 "$dir/out/d.c" --plugin Plug 2>"$dir/err"; then
    fail "a good wiki was refused: $(cat "$dir/err")"
fi
for f in Home Plug Plug-Part; do
    [ -f "$dir/out/en/$f.help" ] || fail "no $f.help"
    grep -q "\"en/$f.help\", \"[0-9a-f]\{64\}\"" "$dir/out/d.c" || fail "no digest for $f"
done
[ -f "$dir/out/en/_Sidebar.help" ] && fail "the sidebar was taken as a page"
grep -q '(help-version (lang "en") (commit "abc1234") (date "2026-12-18") (pages 3))' "$dir/out/en/version" \
    || fail "the version is not as given"
grep -q '(run (kind "page") (text "The plugin") (to "Plug") (ref 0))' "$dir/out/en/Home.help" || fail "no page link"
grep -q '(link (ref 1) (text "a site") (url "https://example.org/x"))' "$dir/out/en/Home.help" \
    || fail "a link's title was taken into its address"
grep -q '(run (kind "ext") (text "a site") (to "") (ref 1))' "$dir/out/en/Home.help" || fail "no link out"
grep -q '(block (kind "head") (depth 0) (n 2))' "$dir/out/en/Plug.help" || fail "no table head"
grep -q '(run (kind "c") (text "x|y")' "$dir/out/en/Plug.help" || fail "a cell split inside code"
grep -q '(code (text "sudo true"))' "$dir/out/en/Plug.help" || fail "no code block"
grep -q '(block (kind "li") (depth 2) (n 0))' "$dir/out/en/Plug-Part.help" || fail "no second level"
grep -q 'two \\"quoted\\"' "$dir/out/en/Plug-Part.help" || fail "quotes not escaped"
grep -q '(block (kind "ol") (depth 1) (n 1))' "$dir/out/en/Plug-Part.help" || fail "no numbered item"

# A long paragraph is split into runs the strict reader takes (255 bytes).
make_wiki
awk 'BEGIN { for (i = 0; i < 300; i++) printf "word%d ", i; print "" }' >> "$dir/wiki/Plug.md"
"$tool" "$dir/wiki" "$dir/out" en x y "$dir/out/d.c" 2>/dev/null || fail "a long paragraph was refused"
long=$(grep -o '(text "[^"]*"' "$dir/out/en/Plug.help" | awk 'length($0) > 255 + 8' | head -1)
[ -z "$long" ] || fail "a run longer than the reader takes"

# Comments are never shown; a glossary's term key is plain and used once.
make_wiki
printf '<!-- term: plugged-in -->\n### Plugged in\n\nA stick.\n\n<!-- translators: secret note -->\n' >> "$dir/wiki/Plug.md"
"$tool" "$dir/wiki" "$dir/out" en x y "$dir/out/d.c" 2>/dev/null || fail "a page with comments was refused"
grep -q 'secret note\|term:' "$dir/out/en/Plug.help" && fail "a comment reached the help"
grep -q '(text "Plugged in")' "$dir/out/en/Plug.help" || fail "the heading after a comment is gone"
printf '<!-- term: plugged-in -->\nAgain.\n' >> "$dir/wiki/Plug.md"
"$tool" "$dir/wiki" "$dir/out" en x y "$dir/out/d.c" 2>"$dir/err" && fail "a term key used twice was taken"
grep -q 'used twice' "$dir/err" || fail "the twice-used key is not named"

# A picture of the wiki's own is copied beside the pages, with its digest
# and its text; one that is not there, not the wiki's own, or not named
# images/<a-z0-9->.jpg or .png, stops the build.
make_wiki
mkdir -p "$dir/wiki/images"
printf 'x' > "$dir/wiki/images/a.jpg"
printf '\n![A picture](images/a.jpg)\n' >> "$dir/wiki/Plug.md"
"$tool" "$dir/wiki" "$dir/out" en x y "$dir/out/d.c" 2>"$dir/err" || fail "a picture of the wiki's own was refused"
grep -q '^(picture (file "a.jpg") (alt "A picture"))$' "$dir/out/en/Plug.help" || fail "the picture is not in the help"
cmp -s "$dir/wiki/images/a.jpg" "$dir/out/images/a.jpg" || fail "the picture was not copied"
grep -q '"images/a.jpg", "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"' "$dir/out/d.c" \
    || fail "the picture's digest is not compiled in"
make_wiki
mkdir -p "$dir/wiki/images"
printf 'x' > "$dir/wiki/images/A.gif"
printf '\n![A picture](images/A.gif)\n' >> "$dir/wiki/Plug.md"
"$tool" "$dir/wiki" "$dir/out" en x y "$dir/out/d.c" 2>/dev/null && fail "a picture of another name was taken"
make_wiki
printf '\n![A picture](images/none.jpg)\n' >> "$dir/wiki/Plug.md"
"$tool" "$dir/wiki" "$dir/out" en x y "$dir/out/d.c" 2>"$dir/err" && fail "a missing picture was taken"
grep -q 'none.jpg' "$dir/err" || fail "the missing picture is not named"
make_wiki
printf '\n![A picture](../secret.jpg)\n' >> "$dir/wiki/Plug.md"
"$tool" "$dir/wiki" "$dir/out" en x y "$dir/out/d.c" 2>/dev/null && fail "a picture outside the wiki was taken"

# A link to a page that is not there.
make_wiki
printf 'See [[Nowhere]].\n' >> "$dir/wiki/Plug.md"
"$tool" "$dir/wiki" "$dir/out" en x y "$dir/out/d.c" 2>"$dir/err" && fail "a dead link was taken"
grep -q 'Nowhere' "$dir/err" || fail "the dead link is not named"

# A link out that is not http or https.
make_wiki
printf 'See [this](javascript:alert(1)).\n' >> "$dir/wiki/Plug.md"
"$tool" "$dir/wiki" "$dir/out" en x y "$dir/out/d.c" 2>/dev/null && fail "a javascript: link was taken"

# A plugin's page not reached from its own.
make_wiki
printf 'The plugin.\n' > "$dir/wiki/Plug.md"
printf 'Home links [[Plug-Part]] itself.\n' >> "$dir/wiki/Home.md"
"$tool" "$dir/wiki" "$dir/out" en x y "$dir/out/d.c" --plugin Plug 2>"$dir/err" && fail "an unreached page was taken"
grep -q 'Plug-Part cannot be reached by links from Plug' "$dir/err" || fail "the unreached page is not named"

exit $status
