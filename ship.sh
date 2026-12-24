#!/usr/bin/env bash
# ship.sh: take a new version from "just arrived" to "on GitHub" in one command.
#
#   ./ship.sh              newest ai-recon-agent-v*.zip in ~/Downloads (or a
#                          VMware shared folder), else the branch claude/release
#   ./ship.sh some.zip     that zip
#
# It installs the new version, checks nothing private is about to be
# published, runs lint and the tests, shows you what changed, and asks before
# it commits, tags and pushes. If anything fails before you say yes, the
# folder goes back to how it was.

set -u
BRANCH="origin/claude/release"
SHARE="${SHIP_SHARE-/mnt/hgfs}"   # the VMware shared folder; the tests point this elsewhere
PRIVATE='^(config/targets\.yaml|targets\.yaml|reports/[^/]+\.[a-z]+|state/[^/]+/.+|logs/.+|rules/.+|\.env.*|wordlists/generated/.+)$'

say()  { printf '\n[ship] %s\n' "$*"; }
stop() { printf '\n[ship] STOPPED: %s\n' "$*" >&2; exit 1; }

# Only ever called after the working tree was confirmed clean, so everything
# this removes is something this run added. Ignored files are not touched.
undo() {
    git reset -q --hard "$BEFORE" && git clean -fdq -e ship.sh
    stop "$1 Nothing was pushed and your folder is back to how it was."
}

newest_zip() {
    find "$HOME/Downloads" "$SHARE" -maxdepth 2 -name 'ai-recon-agent-v*.zip' \
        -printf '%f\t%p\n' 2>/dev/null | sort -V | tail -1 | cut -f2
}

# Is $1 above every version already tagged?
newer() {
    local top
    top=$(git tag -l 'v[0-9]*' | sort -V | tail -1)
    [ "$1" != "$top" ] && [ "$(printf '%s\n%s\n' "$top" "$1" | sort -V | tail -1)" = "$1" ]
}

# CI is on a public repo, so its result can be read without a login.
watch_ci() {
    local url sha
    url=$(git remote get-url origin)
    case "$url" in *github.com*) ;; *) return ;; esac
    sha=$(git rev-parse HEAD)
    url="https://api.github.com/repos/$(echo "$url" | sed -E 's#.*github\.com[:/]##; s#\.git$##')/commits/$sha/check-runs"
    say "Waiting for GitHub's own test run (Ctrl+C to skip, the push is done)"
    for _ in $(seq 24); do
        sleep 10
        case "$(curl -fsS -m 10 "$url" 2>/dev/null | python3 -c '
import json, sys
try: runs = json.load(sys.stdin)["check_runs"]
except Exception: sys.exit()
if runs and all(r["status"] == "completed" for r in runs):
    print("ok" if all(r["conclusion"] == "success" for r in runs) else "bad")' 2>/dev/null)" in
            ok)  say "GitHub's tests passed."; return ;;
            bad) say "GitHub's tests FAILED. Open the Actions tab and send Claude the error."; return ;;
        esac
    done
    say "No result yet. Look at the Actions tab in a minute."
}

main() {
    cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1
    [ -d .git ] || stop "this is not the git folder of the project."
    [ -f .venv/bin/activate ] && . .venv/bin/activate
    [ "$(git branch --show-current)" = main ] || stop "you are not on the main branch."
    local dirty
    dirty=$(git status --porcelain | grep -v ' ship\.sh$')
    [ -z "$dirty" ] || stop "you have unsaved changes. Commit or remove them first:
$dirty"

    say "Checking GitHub"
    git fetch -q origin || stop "could not reach GitHub."
    git merge -q --ff-only origin/main 2>/dev/null \
        || [ -z "$(git log HEAD..origin/main --oneline)" ] \
        || stop "GitHub and this folder have both changed. Ask Claude before going on."
    BEFORE=$(git rev-parse HEAD)

    local zip="${1:-}" v
    if [ -z "$zip" ]; then
        zip=$(newest_zip)
        # A zip left over from an earlier release is not news, and one that was
        # skipped is not an upgrade: only a version above the newest tag is.
        v=$(basename "$zip" | sed -nE 's/^ai-recon-agent-(v[0-9.]+[0-9]).*/\1/p')
        [ -n "$v" ] && ! newer "$v" && zip=""
    fi
    if [ -n "$zip" ]; then
        say "Installing $(basename "$zip")"
        # A drag and drop out of VMware sometimes arrives as an empty file.
        [ -s "$zip" ] || stop "$zip is missing or empty. Download or copy it again."
        unzip -tqq "$zip" >/dev/null 2>&1 || stop "$zip is damaged. Download it again."
        local bad
        bad=$(unzip -Z1 "$zip" | grep -E "$PRIVATE")
        [ -z "$bad" ] || stop "the zip contains private files and was not opened: $bad"
        # "./config/targets.yaml" is the same file by another name and would get
        # past the check above; a file under .git runs as code on commit.
        bad=$(unzip -Z1 "$zip" | grep -E '^/|//|(^|/)\.\.?(/|$)|(^|/)\.git(/|$)|\\' | head -3)
        [ -z "$bad" ] || stop "the zip has unsafe file names and was not opened: $bad"
        unzip -qo "$zip" -d . || undo "Unzipping failed."
    elif [ -n "$(git log "HEAD..$BRANCH" --oneline 2>/dev/null)" ]; then
        say "Installing from $BRANCH"
        git merge -q --ff-only "$BRANCH" || undo "$BRANCH does not follow on from main."
    else
        stop "nothing new: no ai-recon-agent zip in ~/Downloads and nothing on $BRANCH."
    fi

    git add -A
    [ -n "$(git diff --cached --name-only "$BEFORE")" ] \
        || stop "that version is already installed and pushed."
    local version title
    version="v$(sed -nE 's/^__version__ = "([^"]+)".*/\1/p' version.py)"
    [ -z "$(git tag -l "$version")" ] || undo "$version already exists."
    newer "$version" || undo "$version is older than what is already on GitHub."

    local leaked
    leaked=$(git diff --cached --name-only --diff-filter=d "$BEFORE" | grep -E "$PRIVATE")
    [ -z "$leaked" ] || undo "Private files would have been published: $leaked."
    git diff --cached "$BEFORE" | grep -qE '^\+.*sk-ant-[A-Za-z0-9_-]{16}' \
        && undo "Something that looks like an API key is in the changes."

    if ! git diff --cached --quiet "$BEFORE" -- requirements.txt requirements-dev.txt; then
        say "Installing new requirements"
        python3 -m pip install -q -r requirements.txt -r requirements-dev.txt \
            || undo "pip install failed (is .venv set up?)."
    fi
    say "Running lint and tests (about a minute, and it prints nothing until the end)"
    if command -v ruff >/dev/null; then ruff check -q . || undo "Lint failed."; fi
    python3 -m pytest -q 2>&1 | tail -15
    [ "${PIPESTATUS[0]}" -eq 0 ] || undo "Tests failed. Send Claude the lines above."

    # "## [1.6.1] - 2026-12-22 - some title" in the changelog names the commit.
    title=$(sed -nE "s/^## \[${version#v}\] - [0-9-]+ - (.+)$/\1/p" CHANGELOG.md | head -1)
    say "Ready: $version${title:+: $title}"
    git diff --cached --stat "$BEFORE" | tail -30
    if [ "${SHIP_YES:-}" != 1 ]; then
        local answer=""
        # Keys pressed while the tests ran are not an answer.
        [ -t 0 ] && read -r -t 0.2 -n 10000 _
        read -rp $'\n[ship] Commit, tag and push this? [y/N] ' answer
        case "$answer" in y|Y|yes) ;; *) undo "You said no." ;; esac
    fi

    git diff --cached --quiet || git commit -qm "$version${title:+: $title}" \
        || undo "The commit failed."
    git tag "$version"
    # --atomic: main and the tag both arrive or neither does, with one login.
    if ! git push -q --atomic origin main "$version"; then
        git tag -d "$version" >/dev/null
        undo "The push was refused (an expired GitHub token looks like this)."
    fi
    # The copy in Downloads is done with. One in the shared folder is your archive.
    case "$zip" in "$HOME/Downloads/"*) [ -w "$zip" ] && rm -f "$zip" ;; esac
    say "$version is on GitHub."
    watch_ci
}

main "$@"
exit
