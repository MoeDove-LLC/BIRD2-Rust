#!/bin/sh
# Opens an issue for a new release of the original, once for each release:
#   tools/upstream.py news > news.md; tools/news_issue.sh news.md
# Uses the command `gh` with its variables GH_TOKEN and GH_REPO.
set -eu
news=$1
newest=$(sed -n 's/^Releases after .*[ ,]\(v[0-9.]*\)$/\1/p' "$news")
if [ -z "$newest" ]; then
    echo "no new release"
    exit
fi
title="BIRD $newest"
# Closed ones count too: somebody has decided about them.
if gh issue list --state all --limit 1000 --json title --jq '.[].title' | grep -qxF "$title"; then
    echo "there is an issue for $title already"
    exit
fi
body=$(mktemp)
trap 'rm -f "$body"' EXIT
{
    echo "原版 BIRD 发布了 $newest。跟进步骤见 docs/MAINTAINING.md，处理完或决定不跟进后关闭这个 issue。"
    echo "The original has been released as $newest. docs/MAINTAINING.md says how to follow it."
    echo
    # An issue may have 65536 characters.
    head -c 55000 "$news" | iconv -c -f UTF-8 -t UTF-8
    if [ "$(wc -c <"$news")" -gt 55000 ]; then
        printf '\n\n… `tools/upstream.py news` 可以看到完整清单 / prints the whole list.\n'
    fi
} >"$body"
gh issue create --title "$title" --body-file "$body"
