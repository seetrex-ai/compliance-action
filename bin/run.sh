#!/usr/bin/env bash
# Seetrex Compliance Action -- the run.sh step of action.yml.
#
# Order (plan D1 §3, check of T-C1a): visibility, event, default branch,
# inputs; then either a control request (repin/close, no scan) or: the tree of
# GITHUB_SHA is materialised under the work directory, the attestations are
# read from the commit tree, the pinned Trivy download is checked by sha256
# before extraction; then, in a live run only (never in a dry run), the check:
# an OIDC token and the literal body {"check":true}, so that a run Seetrex
# would refuse stops before anything is scanned or composed; then two scans of
# `.` of that tree under `env -i` (no repository trivy.yaml/.trivyignore),
# reduction by the jq filters, size measurement, body check, dry-run report
# or a fresh OIDC token + POST, and the answer handled from files only. Every
# fixed line below is compared verbatim by tests/.
#
# Filters (bin/filters/, all called with -f, input from a file or stdin):
#   sbom.jq, trivy.jq        raw document on stdin -> reduced document (-c)
#   body_check.jq            `jq -n -e` with the body file on stdin (the
#                            filter reads its input itself, so a file with
#                            two JSON values is refused): exit 0 iff the
#                            document push may be sent. Control literals
#                            never pass through it.
#   summary_full.jq,
#   summary_counters.jq      the 200 response file -> markdown (-r); each
#                            prints its own "## Seetrex Compliance" header
#   dry_run.jq               the body file (push or control) -> plain lines
#                            (-r): body keys, string sizes, attestation count;
#                            it never looks inside a document.
#   The rest of a dry run (plan §3 step 15) is run.sh's own (jq cannot hash):
#   each file as sent (name, bytes, sha256), the whole body (bytes, sha256),
#   and the number of SBOM components (every nesting level; a fixed text when
#   an entry of a `components` list is not an object) and of entries of
#   the reduced vulnerability report (also when it is left out). No name,
#   identifier or package of a finding is ever printed.
# A missing filter stops the run before anything is downloaded or sent.
# Tracing off first: a BASH_ENV or SHELLOPTS that turns on xtrace would print
# the request token and the JWT to the log (action.yml also unsets BASH_ENV).
set +x
set -euo pipefail
umask 077

readonly PUSH_URL='https://api.seetrex.com/v1/action/push'
readonly AUDIENCE_QUERY='audience=https%3A%2F%2Fapi.seetrex.com'
readonly CANONICAL_CAP=1048576
readonly BODY_CAP=3145728
readonly MAX_ATTESTATIONS=32

L_PUBLIC='Seetrex Compliance runs on private and internal repositories only. This repository is not private, or its visibility could not be read: nothing was scanned or sent.'
L_NOT_PUSH='Seetrex Compliance records push events only: nothing was sent.'
L_NON_DEFAULT="This run is not on the repository's default branch: nothing was sent."
L_401="Seetrex did not accept this run (401). Either the repository's owner is not admitted yet, or this branch is not the one registered for this repository. If you renamed your default branch, run once with request-repin: true."
L_LEFT_OUT='The vulnerability report was too large to send and was left out; the server was told, and the obligations that read it are not current.'
L_TOO_LARGE='The SBOM and attestations do not fit in one request even without the vulnerability report: nothing was sent.'
L_TRIVY_SHA='The Trivy download does not match its pinned sha256: nothing was scanned or sent.'
# shellcheck disable=SC2016  # literal backticks
L_NO_OIDC='The workflow lacks `permissions: id-token: write`: nothing was sent.'
L_MODEL_NEEDS_PROPOSE='Input propose-with-model needs propose: true as well: nothing was sent.'
# The check (T-C1a): every refusal names what did not happen.
L_CHECK_401="Seetrex did not accept this run (401): nothing was scanned or sent. Either the repository's owner is not admitted yet, this branch is not the one registered for this repository, or the repository asked Seetrex to close its record. If you renamed your default branch, run once with request-repin: true."
L_CHECK_409='This repository is deactivated in Seetrex (409): nothing was scanned or sent.'
L_CHECK_UNSUPPORTED='Seetrex does not support this repository (400): nothing was scanned or sent.'
L_CHECK_400='Seetrex refused the check request (400): nothing was scanned or sent.'
L_CHECK_403='Seetrex refused the origin of the request (403): nothing was scanned or sent.'
L_CHECK_UNREADABLE='Seetrex answered the check with something this version cannot read: nothing was scanned or sent.'
L_CHECK_UNREGISTERED='Seetrex has no record of this repository yet: if this push is accepted, this branch becomes the one Seetrex records for it.'

WORK=""
# shellcheck disable=SC2317  # runs from the EXIT trap below
cleanup() {
  if [ -n "$WORK" ] && [ -d "$WORK" ]; then
    rm -rf -- "$WORK"
  fi
}
trap cleanup EXIT

# Prints a line to the log and appends it to the job summary.
say() {
  printf '%s\n' "$1"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '%s\n\n' "$1" >> "$GITHUB_STEP_SUMMARY"
  fi
}

die() {
  say "$1"
  exit 1
}

# Soft failure (our outage, rate or quota): warning, green job unless strict.
soft_exit() {
  printf '::warning::%s\n' "$1"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '%s\n\n' "$1" >> "$GITHUB_STEP_SUMMARY"
  fi
  if [ "$STRICT" = true ]; then
    exit 1
  fi
  exit 0
}

sha256_of() {
  local line
  line="$(sha256sum -- "$1")"
  printf '%s\n' "${line%% *}"
}

bytes_of() {
  local n
  n="$(wc -c < "$1")"
  printf '%s\n' "${n//[[:space:]]/}"
}

# ------------------------------------------------------------- 1-2. basics
if [ -z "${RUNNER_TEMP:-}" ] || [ ! -d "$RUNNER_TEMP" ]; then
  die "RUNNER_TEMP is not set: nothing was sent."
fi
OUT_DIR="$RUNNER_TEMP/seetrex-out"
rm -rf -- "$OUT_DIR"

jq_version="$(jq --version 2> /dev/null || true)"
jq_version="${jq_version%$'\r'}"
if ! [[ "$jq_version" =~ ^jq-([0-9]+)\.([0-9]+) ]] \
  || [ "${BASH_REMATCH[1]}" -lt 1 ] \
  || { [ "${BASH_REMATCH[1]}" -eq 1 ] && [ "${BASH_REMATCH[2]}" -lt 7 ]; }; then
  die "Seetrex Compliance needs jq 1.7 or later on the runner: nothing was sent."
fi

# ------------------------------------------------------- 3. private only
# Anything but a JSON `true` (false, missing, null, a string, an unreadable or
# absent event file) is treated as public: nothing is scanned, in dry-run too.
if [ -z "${GITHUB_EVENT_PATH:-}" ] || [ ! -f "$GITHUB_EVENT_PATH" ] \
  || ! jq -e '.repository.private == true' "$GITHUB_EVENT_PATH" > /dev/null 2>&1; then
  say "$L_PUBLIC"
  exit 0
fi

# ---------------------------------------------------------- 4. push only
if [ "${GITHUB_EVENT_NAME:-}" != push ]; then
  say "$L_NOT_PUSH"
  exit 0
fi

# ------------------------------------------------- 5. default branch only
default_branch="$(jq -r '.repository.default_branch | strings' "$GITHUB_EVENT_PATH" 2> /dev/null || true)"
default_branch="${default_branch%$'\r'}"
if [ -z "$default_branch" ] || [ "${GITHUB_REF:-}" != "refs/heads/$default_branch" ]; then
  say "$L_NON_DEFAULT"
  exit 0
fi

# ------------------------------------------------- 6-7. identifiers, inputs
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || die "GITHUB_SHA is not a 40-character commit id: nothing was sent."
[[ "${GITHUB_REPOSITORY_ID:-}" =~ ^[0-9]{1,20}$ ]] || die "GITHUB_REPOSITORY_ID is not numeric: nothing was sent."
if [ -z "${GITHUB_WORKSPACE:-}" ] || [ ! -d "$GITHUB_WORKSPACE" ]; then
  die "GITHUB_WORKSPACE is not a directory: nothing was sent."
fi

DRY_RUN="${INPUT_DRY_RUN:-false}"
STRICT="${INPUT_STRICT:-false}"
REPIN="${INPUT_REQUEST_REPIN:-false}"
CLOSE="${INPUT_REQUEST_CLOSE:-false}"
PROPOSE="${INPUT_PROPOSE:-false}"
WITH_MODEL="${INPUT_PROPOSE_WITH_MODEL:-false}"
for pair in "dry-run=$DRY_RUN" "strict=$STRICT" "request-repin=$REPIN" "request-close=$CLOSE" \
  "propose=$PROPOSE" "propose-with-model=$WITH_MODEL"; do
  case "${pair#*=}" in
    true|false) ;;
    *)
      die "Input ${pair%%=*} must be true or false: nothing was sent."
      ;;
  esac
done
SUMMARY="${INPUT_SUMMARY:-full}"
case "$SUMMARY" in
  full|counters) ;;
  *) die "Input summary must be full or counters: nothing was sent." ;;
esac
if [ "$REPIN" = true ] && [ "$CLOSE" = true ]; then
  die "request-repin and request-close cannot be used together: nothing was sent."
fi
if [ "$WITH_MODEL" = true ] && [ "$PROPOSE" != true ]; then
  die "$L_MODEL_NEEDS_PROPOSE"
fi

FILTERS="${GITHUB_ACTION_PATH:-}/bin/filters"
WORK="$(mktemp -d "$RUNNER_TEMP/seetrex-work.XXXXXX")"

# ------------------------------------------------- 16. OIDC token (helper)
# The JWT never touches argv: it is masked, written into a 600 header file and
# the variable is dropped.
fetch_token() {
  if [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || [ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]; then
    die "$L_NO_OIDC"
  fi
  case "$ACTIONS_ID_TOKEN_REQUEST_URL" in
    https://*) ;;
    *) die "The runner's OIDC token URL is not https: nothing was sent." ;;
  esac
  [[ "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" =~ ^[^[:space:]]+$ ]] \
    || die "The runner's OIDC request token is malformed: nothing was sent."
  printf '::add-mask::%s\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN"
  local sep='?' code rc=0 jwt
  case "$ACTIONS_ID_TOKEN_REQUEST_URL" in
    *'?'*) sep='&' ;;
  esac
  printf 'Authorization: Bearer %s\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" > "$WORK/token-request.hdr"
  chmod 600 "$WORK/token-request.hdr"
  code="$(curl -q -sS --proto '=https' --max-time 30 -H @"$WORK/token-request.hdr" \
    -o "$WORK/token.json" -w '%{http_code}' \
    "${ACTIONS_ID_TOKEN_REQUEST_URL}${sep}${AUDIENCE_QUERY}")" || rc=$?
  rm -f -- "$WORK/token-request.hdr"
  if [ "$rc" -ne 0 ] || [ "$code" != 200 ] || [ ! -f "$WORK/token.json" ]; then
    rm -f -- "$WORK/token.json"
    die "The OIDC token could not be obtained from the runner: nothing was sent."
  fi
  jwt="$(jq -r '.value | strings' "$WORK/token.json" 2> /dev/null || true)"
  rm -f -- "$WORK/token.json"
  jwt="${jwt%$'\r'}"
  if ! [[ "$jwt" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$ ]]; then
    die "The OIDC token could not be obtained from the runner: nothing was sent."
  fi
  printf '::add-mask::%s\n' "$jwt"
  printf 'Authorization: Bearer %s\n' "$jwt" > "$WORK/auth.hdr"
  chmod 600 "$WORK/auth.hdr"
  unset jwt
}

# ------------------------------------------------------ 17. POST + retries
HTTP=""
post_once() {
  local code rc=0
  rm -f -- "$WORK/resp"
  code="$(curl -q -sS --proto '=https' --max-time 60 -H @"$WORK/auth.hdr" \
    -H 'Content-Type: application/json' --data-binary @"$WORK/body.json" \
    -o "$WORK/resp" -w '%{http_code}' "$PUSH_URL")" || rc=$?
  if [ "$rc" -ne 0 ] || ! [[ "$code" =~ ^[1-5][0-9][0-9]$ ]]; then
    HTTP=000
  else
    HTTP="$code"
  fi
  [ -f "$WORK/resp" ] || : > "$WORK/resp"
}

resp_is_json() {
  jq -e 'type == "object"' "$WORK/resp" > /dev/null 2>&1
}

# The answer is exactly one JSON value, of any type (an empty or truncated
# body is not).
resp_parses() {
  jq -e -s 'length == 1' "$WORK/resp" > /dev/null 2>&1
}

# The `error` code of the answer, only if it is a short lower-case token.
resp_error() {
  local e
  e="$(jq -r 'if type == "object" then (.error | strings) else empty end' "$WORK/resp" 2> /dev/null || true)"
  e="${e%$'\r'}"
  if [[ "$e" =~ ^[a-z_]{1,64}$ ]]; then
    printf '%s\n' "$e"
  fi
}

# Up to 3 attempts (waits 10 s, 30 s), only when the server or the transport
# asks for it; never on new_repository_budget_reached. Safe: pushes are
# idempotent on the server side. With `check`, a 200 is retried only when it
# is not JSON at all: a JSON answer of the wrong shape is final (check_step).
post_with_retries() {
  local attempt=1 retry delay
  while :; do
    post_once
    retry=0
    case "$HTTP" in
      200)
        if [ "${1:-}" = check ]; then
          resp_parses || retry=1
        else
          resp_is_json || retry=1
        fi
        ;;
      000|408|503) retry=1 ;;
      429) [ "$(resp_error)" = new_repository_budget_reached ] || retry=1 ;;
      5[0-9][0-9]) retry=1 ;;
    esac
    if [ "$retry" = 0 ] || [ "$attempt" -ge 3 ]; then
      return 0
    fi
    delay=10
    if [ "$attempt" -eq 2 ]; then
      delay=30
    fi
    sleep "$delay"
    attempt=$((attempt + 1))
  done
}

# Exit table for everything but a 200 with a JSON object (plan §3 step 19).
handle_failure() {
  local err msg
  case "$HTTP" in
    200) soft_exit "Seetrex answered with something that is not JSON, and the retries ran out: nothing was recorded." ;;
    000) soft_exit "Seetrex could not be reached, and the retries ran out: nothing was recorded." ;;
    408) soft_exit "Seetrex timed out reading the request (408), and the retries ran out: nothing was recorded." ;;
    429)
      if [ "$(resp_error)" = new_repository_budget_reached ]; then
        soft_exit "Seetrex is not admitting new repositories right now (429); the next push will try again: nothing was recorded."
      fi
      soft_exit "Seetrex is limiting the rate of requests (429), and the retries ran out: nothing was recorded."
      ;;
    5[0-9][0-9]) soft_exit "Seetrex is unavailable ($HTTP), and the retries ran out: nothing was recorded." ;;
    400)
      err="$(resp_error)"
      if [ "$err" = repository_not_supported ]; then
        die "Seetrex does not support this repository (400): nothing was recorded."
      fi
      say "Seetrex rejected the request as malformed (400): nothing was recorded."
      # Shown only if the whole message, as it would be printed, is short
      # plain text (bash's `$` is the end of the string, newlines included).
      msg="$(jq -r 'if type == "object" then (.message | strings) else empty end' \
        "$WORK/resp" 2> /dev/null || true)"
      msg="${msg%$'\r'}"
      local re="^[a-z0-9 ,.'-]{1,120}\$"
      if [ -n "$msg" ] && [[ "$msg" =~ $re ]]; then
        say "Seetrex said: $msg"
      fi
      exit 1
      ;;
    401) die "$L_401" ;;
    403) die "Seetrex refused the origin of the request (403): nothing was recorded." ;;
    409) die "This repository is deactivated in Seetrex (409): nothing was recorded." ;;
    413) die "The request was too large for Seetrex (413): nothing was recorded." ;;
    *) die "Seetrex answered with an unexpected code ($HTTP): nothing was recorded." ;;
  esac
}

# ------------------------------------------------------------ 8. control
if [ "$REPIN" = true ] || [ "$CLOSE" = true ]; then
  what=repin
  if [ "$CLOSE" = true ]; then
    what=close
  fi
  printf '{"%s":true}' "$what" > "$WORK/body.json"
  if [ "$DRY_RUN" = true ]; then
    if [ -f "$FILTERS/dry_run.jq" ]; then
      jq -r -f "$FILTERS/dry_run.jq" < "$WORK/body.json" > "$WORK/dry.md" \
        || die "The dry-run report could not be rendered."
      cat "$WORK/dry.md"
      if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        cat "$WORK/dry.md" >> "$GITHUB_STEP_SUMMARY"
      fi
    fi
    say "Dry run: a $what request would be sent to Seetrex, with no documents. Nothing was sent."
    exit 0
  fi
  fetch_token
  post_with_retries
  if [ "$HTTP" = 200 ] && resp_is_json; then
    say "Seetrex accepted the $what request."
    exit 0
  fi
  handle_failure
fi

# ------------------------------------------------------- filters present
for f in sbom trivy body_check summary_full summary_counters dry_run facts summary_proposals; do
  [ -f "$FILTERS/$f.jq" ] || die "The Action is incomplete (bin/filters/$f.jq is missing): nothing was scanned or sent."
done
for f in detect propose; do
  [ -f "${GITHUB_ACTION_PATH:-}/bin/$f.sh" ] || die "The Action is incomplete (bin/$f.sh is missing): nothing was scanned or sent."
done

# ------------------------------------------------ 20. proposals (opt-in)
# bin/propose.sh runs in its own process, after the record of the push was
# handled (or, in a dry run, after the dry-run report): its exit 1 is a
# warning it already printed, a failed job only with strict, never a lost
# record. With propose: false nothing of it runs and nothing changes in what
# leaves the runner.
final_rc=0
propose_step() {
  local rc=0
  bash "${GITHUB_ACTION_PATH:-}/bin/propose.sh" "$WORK" "$FILTERS" "$OUT_DIR" "$1" "$WITH_MODEL" || rc=$?
  if [ "$rc" -ne 0 ] && [ "$STRICT" = true ]; then
    final_rc=1
  fi
}
# Every git call that reads the commit goes through git_commit: replace refs
# are off (an earlier step could `git replace` the commit, a tree or a blob
# with another object), and a partial clone never fetches a missing object
# from its remote (it fails closed instead).
git_commit() {
  GIT_NO_REPLACE_OBJECTS=1 GIT_NO_LAZY_FETCH=1 \
    git --no-replace-objects -C "$GITHUB_WORKSPACE" "$@"
}
L_UNREADABLE='The commit of this run could not be read from the workspace: nothing was scanned or sent.'
git_commit cat-file -e "$GITHUB_SHA^{commit}" 2> /dev/null \
  || die "The commit of this run is not checked out in the workspace (run actions/checkout first): nothing was scanned or sent."
# What Trivy scans is the tree of GITHUB_SHA, written under WORK blob by blob
# with `git cat-file blob`, byte for byte as committed: no file of the
# worktree (modified, staged or untracked), whatever HEAD the workflow checked
# out (so there is no HEAD == GITHUB_SHA check), and no checkout conversion:
# attributes (committed, untracked, $GIT_DIR/info/attributes,
# core.attributesFile), core.autocrlf/core.eol, filters (LFS pointers stay
# the pointer text as committed) and export-ignore play no part. The user's
# index and worktree are not touched. Regular files only (100755 keeps its
# executable bit); symbolic links (120000) and submodules (160000) are not
# written, so nothing is written or read through a link. A path that is
# absolute, has an empty, `.` or `..` component, or a `.git` component (any
# case) is refused: git itself never checks such a path out.
mkdir "$WORK/tree"
git_commit ls-tree -r -z --full-tree "$GITHUB_SHA" > "$WORK/tree.list" 2> /dev/null \
  || die "$L_UNREADABLE"
while IFS= read -r -d '' entry; do
  meta="${entry%%$'\t'*}"
  path="${entry#*$'\t'}"
  read -r mode otype oid <<< "$meta"
  case "$mode" in
    100644|100755) ;;
    *) continue ;;
  esac
  [ "$otype" = blob ] || die "$L_UNREADABLE"
  case "/${path,,}/" in
    *//*|*/./*|*/../*|*/.git/*) die "$L_UNREADABLE" ;;
  esac
  if [ "${path%/*}" != "$path" ]; then
    mkdir -p -- "$WORK/tree/${path%/*}" 2> /dev/null || die "$L_UNREADABLE"
  fi
  git_commit cat-file blob "$oid" > "$WORK/tree/$path" 2> /dev/null || die "$L_UNREADABLE"
  if [ "$mode" = 100755 ]; then
    chmod u+x -- "$WORK/tree/$path"
  fi
done < "$WORK/tree.list"
rm -f -- "$WORK/tree.list"

# ---------------------------------------------- 13. attestations (commit tree)
# Only what is committed at GITHUB_SHA, never the worktree: regular blobs named
# *.json directly under .seetrex/attestations/.
mkdir "$WORK/att"
git_commit ls-tree -z --full-tree "$GITHUB_SHA" .seetrex/attestations/ > "$WORK/att.tree" \
  || die "The attestations could not be listed from the commit: nothing was sent."
n_att=0
while IFS= read -r -d '' entry; do
  meta="${entry%%$'\t'*}"
  path="${entry#*$'\t'}"
  read -r mode otype oid <<< "$meta"
  case "$mode" in
    100644|100755) ;;
    *) continue ;;
  esac
  [ "$otype" = blob ] || continue
  [[ "$path" =~ ^\.seetrex/attestations/[^/]+\.json$ ]] || continue
  n_att=$((n_att + 1))
  if [ "$n_att" -gt "$MAX_ATTESTATIONS" ]; then
    die "More than $MAX_ATTESTATIONS attestation files are committed in .seetrex/attestations/: nothing was sent."
  fi
  git_commit cat-file blob "$oid" > "$WORK/att/$n_att.json" \
    || die "The attestations could not be read from the commit: nothing was sent."
  printf '%s' "$path" > "$WORK/att/$n_att.path"
done < "$WORK/att.tree"
: > "$WORK/att.jsonl"
for ((i = 1; i <= n_att; i++)); do
  jq -Rs . "$WORK/att/$i.json" >> "$WORK/att.jsonl"
done
jq -s . "$WORK/att.jsonl" > "$WORK/att.json"

# ---------------------------------------------------------- 9. Trivy pin
pin="${GITHUB_ACTION_PATH:-}/bin/trivy.pin"
[ -f "$pin" ] || die "bin/trivy.pin is missing: nothing was scanned or sent."
trivy_version=""
sha_64=""
sha_arm=""
while IFS= read -r line || [ -n "$line" ]; do
  line="${line%$'\r'}"
  if [[ "$line" =~ ^TRIVY_VERSION=([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
    trivy_version="${BASH_REMATCH[1]}"
  elif [[ "$line" =~ ^TRIVY_SHA256_LINUX_64BIT=([0-9a-f]{64})$ ]]; then
    sha_64="${BASH_REMATCH[1]}"
  elif [[ "$line" =~ ^TRIVY_SHA256_LINUX_ARM64=([0-9a-f]{64})$ ]]; then
    sha_arm="${BASH_REMATCH[1]}"
  fi
done < "$pin"
if [ -z "$trivy_version" ] || [ -z "$sha_64" ] || [ -z "$sha_arm" ]; then
  die "bin/trivy.pin is malformed: nothing was scanned or sent."
fi
[ "${RUNNER_OS:-}" = Linux ] || die "Seetrex Compliance runs on Linux runners only: nothing was scanned or sent."
case "$(uname -m)" in
  x86_64|amd64) asset=Linux-64bit; want_sha="$sha_64" ;;
  aarch64|arm64) asset=Linux-ARM64; want_sha="$sha_arm" ;;
  *) die "Seetrex Compliance runs on x86_64 and arm64 runners only: nothing was scanned or sent." ;;
esac

trivy_url="https://github.com/aquasecurity/trivy/releases/download/v${trivy_version}/trivy_${trivy_version}_${asset}.tar.gz"
curl -q -fsSL --proto '=https' --max-time 300 -o "$WORK/trivy.tar.gz" "$trivy_url" \
  || die "The Trivy download failed: nothing was scanned or sent."
printf '%s  trivy.tar.gz\n' "$want_sha" > "$WORK/trivy.sha256"
# The checksum is verified BEFORE anything is extracted.
( cd "$WORK" && sha256sum -c --status trivy.sha256 ) || die "$L_TRIVY_SHA"
mkdir "$WORK/trivy-bin"
( cd "$WORK/trivy-bin" && tar -xzf ../trivy.tar.gz trivy ) \
  || die "The Trivy download could not be unpacked: nothing was scanned or sent."
TRIVY="$WORK/trivy-bin/trivy"
[ -f "$TRIVY" ] || die "The Trivy download could not be unpacked: nothing was scanned or sent."
chmod 700 "$TRIVY"

# ------------------------------------------------------------- 9b. check
# Live run only (a dry run sends nothing, not even this): after every local
# validation and the download, before anything is scanned or composed, Seetrex
# is asked whether a push of this run would pass the token and the pin. The
# body is the literal {"check":true}, never a document; its own OIDC token,
# dropped afterwards (the push asks for a fresh one). A refusal, or a 200 in
# JSON that is not exactly {repo_slug, requested: "check", registered}, stops
# the run (exit 1, no retry); our outage, a rate limit or a 200 that is not
# JSON at all is soft, as for the push. Retries as the push
# (post_with_retries check).
check_step() {
  local reason
  printf '{"check":true}' > "$WORK/body.json"
  fetch_token
  post_with_retries check
  rm -f -- "$WORK/auth.hdr" "$WORK/body.json"
  case "$HTTP" in
    200)
      resp_parses \
        || soft_exit "Seetrex answered the check with something that is not JSON, and the retries ran out: nothing was scanned or sent."
      jq -e -s --arg slug "gh-$GITHUB_REPOSITORY_ID" \
        '.[0] | type == "object" and keys == ["registered", "repo_slug", "requested"]
           and .requested == "check" and (.registered | type) == "boolean" and .repo_slug == $slug' \
        "$WORK/resp" > /dev/null 2>&1 || die "$L_CHECK_UNREADABLE"
      if jq -e '.registered == false' "$WORK/resp" > /dev/null 2>&1; then
        say "$L_CHECK_UNREGISTERED"
      fi
      ;;
    000) soft_exit "Seetrex could not be reached to check this run, and the retries ran out: nothing was scanned or sent." ;;
    408) soft_exit "Seetrex timed out reading the check request (408), and the retries ran out: nothing was scanned or sent." ;;
    429)
      if [ "$(resp_error)" = new_repository_budget_reached ]; then
        soft_exit "Seetrex is not admitting new repositories right now (429); the next push will try again: nothing was scanned or sent."
      fi
      soft_exit "Seetrex is limiting the rate of requests (429), and the retries ran out: nothing was scanned or sent."
      ;;
    5[0-9][0-9]) soft_exit "Seetrex is unavailable ($HTTP), and the retries ran out: nothing was scanned or sent." ;;
    400)
      if [ "$(resp_error)" = repository_not_supported ]; then
        die "$L_CHECK_UNSUPPORTED"
      fi
      say "$L_CHECK_400"
      # The reason only as a plain token, checked whole inside jq (`jq -r`
      # would print "a\nb" as two lines, each a plain token on its own).
      reason="$(jq -r 'if type == "object" then (.reason | strings
          | select(length >= 1 and length <= 64 and gsub("[a-z_]"; "") == "")) else empty end' \
        "$WORK/resp" 2> /dev/null || true)"
      reason="${reason%$'\r'}"
      if [ -n "$reason" ]; then
        say "Seetrex said: reason \`$reason\`"
      fi
      exit 1
      ;;
    401) die "$L_CHECK_401" ;;
    403) die "$L_CHECK_403" ;;
    409) die "$L_CHECK_409" ;;
    *) die "Seetrex answered the check with an unexpected code ($HTTP): nothing was scanned or sent." ;;
  esac
}
if [ "$DRY_RUN" != true ]; then
  check_step
fi

# ---------------------------------------------------------- 10. scans
# Only `.` is scanned, from the commit's tree, so no runner path names the
# subject; Trivy sees a minimal environment (no runner tokens) and writes
# under WORK. `--config ''` and `--ignorefile ''`: Trivy would otherwise read
# trivy.yaml and .trivyignore from its cwd, i.e. from the repository (measured
# with 0.76.1: a committed trivy.yaml redirected the database download).
CACHE_DIR="$RUNNER_TEMP/seetrex-trivy-cache"
mkdir -p "$CACHE_DIR"
# HOME is an empty directory of the run, so no user config reaches Trivy.
mkdir "$WORK/home"
scan_env=(PATH="$PATH" HOME="$WORK/home" TMPDIR="${TMPDIR:-/tmp}" LANG="${LANG:-C.UTF-8}")
for v in HTTPS_PROXY HTTP_PROXY NO_PROXY https_proxy http_proxy no_proxy; do
  if [ -n "${!v:-}" ]; then
    scan_env+=("$v=${!v}")
  fi
done
common_flags=(--scanners vuln --quiet --skip-version-check --disable-telemetry --offline-scan
  --config '' --ignorefile '' --cache-dir "$CACHE_DIR")
cd "$WORK/tree"
env -i "${scan_env[@]}" "$TRIVY" fs --format json "${common_flags[@]}" \
  --output "$WORK/trivy.raw.json" . \
  || die "The vulnerability scan failed: nothing was sent."
env -i "${scan_env[@]}" "$TRIVY" fs --format cyclonedx --skip-db-update "${common_flags[@]}" \
  --output "$WORK/sbom.raw.json" . \
  || die "The SBOM scan failed: nothing was sent."

# ------------------------------------------------------- 11-12. reduction
jq -c -f "$FILTERS/sbom.jq" < "$WORK/sbom.raw.json" > "$WORK/sbom.json" \
  || die "The SBOM could not be reduced: nothing was sent."
jq -c -f "$FILTERS/trivy.jq" < "$WORK/trivy.raw.json" > "$WORK/trivy.json" \
  || die "The vulnerability report could not be reduced: nothing was sent."
rm -f -- "$WORK/sbom.raw.json" "$WORK/trivy.raw.json"

# ------------------------------------------------------------ 14. measure
# build_body <with_trivy|left_out>: body from files only (never argv).
build_body() {
  if [ "$1" = with_trivy ]; then
    jq -cn --rawfile sbom "$WORK/sbom.json" --rawfile trivy "$WORK/trivy.json" \
      --slurpfile att "$WORK/att.json" \
      '{sbom: ($sbom | rtrimstr("\n")), trivy: ($trivy | rtrimstr("\n"))}
       + (if ($att[0] | length) > 0 then {attestations: $att[0]} else {} end)' \
      > "$WORK/body.json"
  else
    jq -cn --rawfile sbom "$WORK/sbom.json" --slurpfile att "$WORK/att.json" \
      '{sbom: ($sbom | rtrimstr("\n")), trivy_left_out: true}
       + (if ($att[0] | length) > 0 then {attestations: $att[0]} else {} end)' \
      > "$WORK/body.json"
  fi
}

jq -cjS . "$WORK/trivy.json" > "$WORK/trivy.canonical"
left_out=false
if [ "$(bytes_of "$WORK/trivy.canonical")" -gt "$CANONICAL_CAP" ]; then
  left_out=true
fi
rm -f -- "$WORK/trivy.canonical"
if [ "$left_out" = false ]; then
  build_body with_trivy
  if [ "$(bytes_of "$WORK/body.json")" -gt "$BODY_CAP" ]; then
    left_out=true
  fi
fi
if [ "$left_out" = true ]; then
  build_body left_out
  if [ "$(bytes_of "$WORK/body.json")" -gt "$BODY_CAP" ]; then
    die "$L_TOO_LARGE"
  fi
fi
jq -n -e -f "$FILTERS/body_check.jq" < "$WORK/body.json" > /dev/null 2>&1 \
  || die "The request body failed its own check: nothing was sent."

# ------------------------------------------------------------ 15. dry run
# Plan §3 step 15: files, sizes, sha256, body keys, counts. dry_run.jq gives
# the body keys and string sizes; the files (as they would be sent), the whole
# body and the two counts are measured here. No token, no POST, no artifact.
dry_file_line() {
  printf -- '- %s: %s bytes, sha256 %s\n' "$1" "$(bytes_of "$2")" "$(sha256_of "$2")"
}

write_dry_run_report() {
  local key i name components vulns
  {
    printf '## Seetrex Compliance (dry run)\n\n'
    jq -r -f "$FILTERS/dry_run.jq" < "$WORK/body.json"
    printf '\nFiles, as they would be sent:\n\n'
    for key in sbom trivy; do
      if jq -e --arg k "$key" 'has($k)' "$WORK/body.json" > /dev/null; then
        jq -j --arg k "$key" '.[$k]' "$WORK/body.json" > "$WORK/dry.part"
        dry_file_line "$key" "$WORK/dry.part"
      fi
    done
    for ((i = 1; i <= n_att; i++)); do
      jq -j --argjson i "$((i - 1))" '.attestations[$i]' "$WORK/body.json" > "$WORK/dry.part"
      name="attestation $i"
      if [[ "$(cat "$WORK/att/$i.path")" =~ ^\.seetrex/attestations/[A-Za-z0-9._-]{1,128}\.json$ ]]; then
        name="$(cat "$WORK/att/$i.path")"
      fi
      dry_file_line "$name" "$WORK/dry.part"
    done
    dry_file_line "request body" "$WORK/body.json"
    # Every element of every `components` list, at every level. An element
    # that is not an object, or a `components` that is not a list (Trivy
    # generates neither; the server refuses such an SBOM), makes the count a
    # fixed text instead of a number: the report still describes the body.
    # `entries` only ever sees objects: sbom.jq refuses a non-object root and
    # the recursion only descends into object entries.
    components="$(jq -r '
      def entries:
        if .components == null then empty
        elif (.components | type) != "array" then "bad"
        else .components[] | if type == "object" then "ok", entries else "bad" end
        end;
      [entries] | if any(. == "bad") then "(not counted: an entry of components is not a component)"
                  else length end' "$WORK/sbom.json")"
    vulns="$(jq '[.Results[]?.Vulnerabilities[]?] | length' "$WORK/trivy.json")"
    printf '\nCounts:\n\n'
    printf -- '- SBOM components (every level): %s\n' "${components%$'\r'}"
    if [ "$left_out" = true ]; then
      printf -- '- vulnerability report entries: %s (the report is left out)\n' "${vulns%$'\r'}"
    else
      printf -- '- vulnerability report entries: %s\n' "${vulns%$'\r'}"
    fi
    printf -- '- attestations: %s\n\n' "$n_att"
  } > "$WORK/dry.md"
  rm -f -- "$WORK/dry.part"
}

if [ "$DRY_RUN" = true ]; then
  # Called plainly so that `set -e` stays in force inside it.
  write_dry_run_report
  cat "$WORK/dry.md"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    cat "$WORK/dry.md" >> "$GITHUB_STEP_SUMMARY"
  fi
  if [ "$PROPOSE" = true ]; then
    propose_step true
  fi
  say "Dry run: nothing was sent to Seetrex."
  exit "$final_rc"
fi

# ------------------------------------------------------- 16-17. send
# A fresh token: the check's was dropped after the check.
fetch_token
post_with_retries
if ! { [ "$HTTP" = 200 ] && resp_is_json; }; then
  handle_failure
fi

# ------------------------------------------------- 18. the 200 answer
if [ "$left_out" = true ]; then
  say "$L_LEFT_OUT"
fi
if jq -r -f "$FILTERS/summary_$SUMMARY.jq" "$WORK/resp" > "$WORK/summary.md" 2> /dev/null; then
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    cat "$WORK/summary.md" >> "$GITHUB_STEP_SUMMARY"
  fi
else
  say "The job summary could not be rendered from Seetrex's answer."
  final_rc=1
fi

# Categories the server did not read, with a fixed text; only plain tokens.
# The whole string is checked inside jq: `jq -r` would print "a\nb" as two
# lines, each a plain token on its own (and jq's `$` also matches before a
# final newline, hence the character count instead of a regex).
jq -r '.skipped // [] | if type == "array" then .[] | strings
       | select(length >= 1 and length <= 64 and gsub("[a-z_]"; "") == "")
       else empty end' \
  "$WORK/resp" > "$WORK/skipped" 2> /dev/null || : > "$WORK/skipped"
while IFS= read -r category || [ -n "$category" ]; do
  category="${category%$'\r'}"
  printf 'Seetrex did not read the document of category %s in this push; the obligations that read it are not current.\n' "$category"
done < "$WORK/skipped"

# The record: only a non-null record of THIS repository is kept, as a file.
if jq -e '.record != null' "$WORK/resp" > /dev/null 2>&1; then
  if jq -e --arg slug "gh-$GITHUB_REPOSITORY_ID" \
    '(.record | type) == "object" and .record.slug == $slug' "$WORK/resp" > /dev/null 2>&1; then
    mkdir -p "$OUT_DIR"
    jq '.record' "$WORK/resp" > "$OUT_DIR/seetrex-record.json"
    if [ -n "${GITHUB_OUTPUT:-}" ]; then
      printf 'record=%s\n' "$OUT_DIR/seetrex-record.json" >> "$GITHUB_OUTPUT"
    fi
  else
    say "The record in Seetrex's answer does not belong to this repository: it was not kept."
    final_rc=1
  fi
fi

say "Seetrex recorded this push."
if [ "$(jq -r '.quota | strings' "$WORK/resp" 2> /dev/null || true)" = reached ]; then
  printf '::warning::%s\n' "Seetrex reports that this repository's quota is reached."
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '%s\n\n' "Seetrex reports that this repository's quota is reached." >> "$GITHUB_STEP_SUMMARY"
  fi
  if [ "$STRICT" = true ]; then
    final_rc=1
  fi
fi
if [ "$PROPOSE" = true ]; then
  propose_step false
fi
exit "$final_rc"
