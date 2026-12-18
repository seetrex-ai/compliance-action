# shellcheck shell=bash
# shellcheck disable=SC2016  # literal backticks in expected lines
# Dynamic tests of the check of bin/run.sh (T-C1a): before anything is
# scanned or composed, a live run sends its OIDC token and the literal body
# {"check":true} to the push URL, and stops on a refusal. The curl shim serves
# the check from its own lane (set_check_response, tests/lib.sh), so the API
# queue of these tests holds the push and nothing else.

FIXTURES_CHECK="$TESTS_DIR/fixtures/run"

# The kind of every curl call of the run, in order, on one line:
# download | token | check | push | api | other.
_call_kinds() {
  local i c u k out=""
  c="$(curl_count)"
  for ((i = 1; i <= c; i++)); do
    u="$(curl_call "$i" url)"
    case "$u" in
      "$TRIVY_DOWNLOAD_PREFIX"*) k=download ;;
      https://token.invalid/*) k=token ;;
      "$SEETREX_PUSH_URL")
        if _is_check_call "$i"; then k=check; else k=push; fi
        ;;
      https://api.seetrex.com/*) k=api ;;
      *) k=other ;;
    esac
    out="$out${out:+ }$k"
  done
  printf '%s\n' "$out"
}

# _assert_nothing_scanned_nor_sent <label>: Trivy never ran, no document left
# (no API call but the check), no record, no "recorded" line.
_assert_nothing_scanned_nor_sent() {
  if trivy_ran; then fail "$1: trivy ran"; fi
  assert_eq 0 "$(trivy_invocations)" "$1: no trivy invocation"
  assert_eq 0 "$(api_call_count)" "$1: no push nor any other call to Seetrex"
  assert_file_not_contains "$GITHUB_OUTPUT" "record=" "$1: a record output"
  assert_no_file "$RUNNER_TEMP/seetrex-out/seetrex-record.json" "$1: a record file"
  assert_file_not_contains "$RUN_STDOUT" "Seetrex recorded" "$1: told as recorded"
}

test_intent_check_refused_401_scans_composes_and_sends_nothing() {
  # INTENT: a live run whose check Seetrex refuses with 401 (owner not
  # admitted, branch not the pin, or a repository that asked to close) ends
  # with exit 1 and the fixed line, in the log and the job summary, after
  # exactly one request to Seetrex: the literal body {"check":true} with the
  # run's JWT and a JSON content type. Nothing was scanned (Trivy never ran),
  # no document was composed or sent, no record is kept, no retry.
  # CONTEXT: task T-C1a (H6 of the exit plan): before v1.2.0 a refused run
  # scanned the repository and sent its SBOM and report, which the server
  # only refused afterwards; the check makes the refusal arrive first.
  # EXPIRES IF: the server stops answering {"check":true}.
  local n
  setup_case
  set_check_response 401 "$FIXTURES_CHECK/resp-401.json"
  set_api_response 200 "$FIXTURES_CHECK/resp-200.json"
  run_action
  assert_rc 1
  assert_line_eq "$RUN_STDOUT" "$L_CHECK_401" "the fixed line in the log"
  assert_line_eq "$GITHUB_STEP_SUMMARY" "$L_CHECK_401" "the fixed line in the summary"
  assert_eq 1 "$(check_call_count)" "one check"
  assert_eq 1 "$(_count_urls_with_prefix https://api.seetrex.com/)" "one request to Seetrex in all"
  n="$(check_calls)"
  assert_eq '{"check":true}' "$(curl_call "$n" body)" "the body is the literal check"
  assert_eq 14 "$(wc -c < "$(curl_call_dir "$n")/body" | tr -d ' \r')" "byte for byte, no newline"
  assert_eq POST "$(curl_call "$n" method)" "a POST"
  assert_line_eq "$(curl_call_dir "$n")/headers" "Authorization: Bearer $FAKE_JWT" "the check carries the JWT"
  assert_line_eq "$(curl_call_dir "$n")/headers" "Content-Type: application/json" "the check is JSON"
  assert_eq 0 "$(sleep_count)" "no retry on a 401"
  _assert_nothing_scanned_nor_sent "401"
}

test_intent_check_refusals_stop_before_the_scan() {
  # INTENT: every refusal of the check stops the run with exit 1 and a fixed
  # line, before the scan: 409 (deactivated), 400 repository_not_supported,
  # any other 400 (with "Seetrex said: reason `<r>`" only when the reason is a
  # plain lower-case token, checked whole), 403 (origin) and an unexpected
  # code. A hostile reason never reaches the log or the summary.
  # CONTEXT: task T-C1a, exit table of the plan; the reason is server text
  # printed into the log, where a newline would start a workflow command.
  # EXPIRES IF: the server stops answering {"check":true}.
  local kind want
  for kind in 409 unsupported reason hostile long upper 403 418; do
    setup_case
    case "$kind" in
      409) set_check_response 409 "$FIXTURES_CHECK/resp-409.json"; want="$L_CHECK_409" ;;
      unsupported) set_check_response 400 "$FIXTURES_CHECK/resp-400-unsupported.json"; want="$L_CHECK_UNSUPPORTED" ;;
      reason) set_check_response 400 "$FIXTURES_CHECK/resp-400-malformed-reason.json"; want="$L_CHECK_400" ;;
      hostile)
        jq -n '{error: "bad_request", reason: "x\n::warning::y", category: null}' > "$CASE_DIR/hostile.json"
        set_check_response 400 "$CASE_DIR/hostile.json"
        want="$L_CHECK_400"
        ;;
      long)
        jq -n '{error: "bad_request", reason: ("a" * 65), category: null}' > "$CASE_DIR/long.json"
        set_check_response 400 "$CASE_DIR/long.json"
        want="$L_CHECK_400"
        ;;
      upper)
        jq -n '{error: "bad_request", reason: "Bad_Reason9", category: null}' > "$CASE_DIR/upper.json"
        set_check_response 400 "$CASE_DIR/upper.json"
        want="$L_CHECK_400"
        ;;
      403)
        printf '{"error":"forbidden"}\n' > "$CASE_DIR/r403.json"
        set_check_response 403 "$CASE_DIR/r403.json"
        want="$L_CHECK_403"
        ;;
      418)
        printf '{"error":"teapot"}\n' > "$CASE_DIR/r418.json"
        set_check_response 418 "$CASE_DIR/r418.json"
        want="Seetrex answered the check with an unexpected code (418): nothing was scanned or sent."
        ;;
    esac
    set_api_response 200 "$FIXTURES_CHECK/resp-200.json"
    run_action
    assert_rc 1
    assert_line_eq "$RUN_STDOUT" "$want" "$kind: the fixed line"
    assert_line_eq "$GITHUB_STEP_SUMMARY" "$want" "$kind: the fixed line in the summary"
    assert_eq 1 "$(check_call_count)" "$kind: one check, no retry"
    assert_eq 0 "$(sleep_count)" "$kind: no wait"
    _assert_nothing_scanned_nor_sent "$kind"
    case "$kind" in
      reason)
        assert_line_eq "$RUN_STDOUT" 'Seetrex said: reason `control_request_malformed`' "reason: the plain token is shown"
        ;;
      *)
        assert_file_not_contains "$RUN_STDOUT" "Seetrex said" "$kind: no reason line"
        ;;
    esac
    assert_file_not_contains "$RUN_STDOUT" "::warning::" "$kind: a workflow command in the log"
    assert_file_not_contains "$GITHUB_STEP_SUMMARY" "::warning::" "$kind: a workflow command in the summary"
  done
}

test_intent_check_retries_like_the_push() {
  # INTENT: the check is retried as the push is (3 attempts, waits 10 s and
  # 30 s) on 503, 408, 429 rate_limited, a 200 that is not JSON or a
  # transport failure, never on new_repository_budget_reached; a check that
  # then passes lets the push go; one that does not is our outage or a rate
  # limit: a warning, exit 0 (exit 1 with strict), and still nothing scanned
  # or sent.
  # CONTEXT: task T-C1a, plan "Retry policy = post_with_retries on the check
  # body"; a refusal of the run fails it, an outage of ours never does.
  # EXPIRES IF: the server stops answering {"check":true}.
  local strict want kind line
  # 503, 503, 200: three checks, the two waits, then the push.
  setup_case
  set_check_response 503 "$FIXTURES_CHECK/resp-503.json"
  set_check_response 503 "$FIXTURES_CHECK/resp-503.json"
  set_check_response 200 "$FIXTURES_CHECK/resp-check-200.json"
  set_api_response 200 "$FIXTURES_CHECK/resp-200.json"
  run_action
  assert_rc 0
  assert_eq 3 "$(check_call_count)" "503, 503, 200: three checks"
  assert_eq "10 30" "$(sleep_log | tr '\n' ' ' | sed 's/ $//')" "503, 503, 200: waits 10 and 30"
  assert_eq 1 "$(api_call_count)" "503, 503, 200: then the push"
  assert_line_eq "$RUN_STDOUT" "Seetrex recorded this push." "503, 503, 200: recorded"

  # Transport failure three times: soft, exit 1 only with strict.
  for strict in false true; do
    setup_case
    set_check_transport_error 7
    set_api_response 200 "$FIXTURES_CHECK/resp-200.json"
    run_action strict="$strict"
    want=0
    [ "$strict" = false ] || want=1
    assert_rc "$want"
    assert_eq 3 "$(check_call_count)" "000 strict=$strict: three checks"
    assert_line_eq "$RUN_STDOUT" "::warning::Seetrex could not be reached to check this run, and the retries ran out: nothing was scanned or sent." \
      "000 strict=$strict: the warning"
    _assert_nothing_scanned_nor_sent "000 strict=$strict"
  done

  # 408, 429 rate_limited, 500 and a 200 that is not one JSON value (HTML, an
  # empty body, or a valid answer followed by another value), three times
  # each: soft.
  for kind in 408 rate 500 html empty two; do
    setup_case
    case "$kind" in
      408)
        set_check_response 408 "$FIXTURES_CHECK/resp-503.json"
        line="Seetrex timed out reading the check request (408), and the retries ran out: nothing was scanned or sent."
        ;;
      rate)
        set_check_response 429 "$FIXTURES_CHECK/resp-429-rate.json"
        line="Seetrex is limiting the rate of requests (429), and the retries ran out: nothing was scanned or sent."
        ;;
      500)
        set_check_response 500 "$FIXTURES_CHECK/resp-503.json"
        line="Seetrex is unavailable (500), and the retries ran out: nothing was scanned or sent."
        ;;
      html)
        set_check_response 200 "$FIXTURES_CHECK/resp-html.html"
        line="Seetrex answered the check with something that is not JSON, and the retries ran out: nothing was scanned or sent."
        ;;
      empty)
        : > "$CASE_DIR/empty.json"
        set_check_response 200 "$CASE_DIR/empty.json"
        line="Seetrex answered the check with something that is not JSON, and the retries ran out: nothing was scanned or sent."
        ;;
      two)
        jq -cn --arg s "gh-$TEST_REPO_ID" '{repo_slug: $s, requested: "check", registered: true}, {x: 1}' \
          > "$CASE_DIR/two.json"
        set_check_response 200 "$CASE_DIR/two.json"
        line="Seetrex answered the check with something that is not JSON, and the retries ran out: nothing was scanned or sent."
        ;;
    esac
    set_api_response 200 "$FIXTURES_CHECK/resp-200.json"
    run_action
    assert_rc 0
    assert_eq 3 "$(check_call_count)" "$kind: three checks"
    assert_eq "10 30" "$(sleep_log | tr '\n' ' ' | sed 's/ $//')" "$kind: waits 10 and 30"
    assert_line_eq "$RUN_STDOUT" "::warning::$line" "$kind: the warning"
    assert_line_eq "$GITHUB_STEP_SUMMARY" "$line" "$kind: the line in the summary"
    _assert_nothing_scanned_nor_sent "$kind"
  done

  # 429 new_repository_budget_reached: no retry.
  setup_case
  set_check_response 429 "$FIXTURES_CHECK/resp-429-budget.json"
  set_api_response 200 "$FIXTURES_CHECK/resp-200.json"
  run_action
  assert_rc 0
  assert_eq 1 "$(check_call_count)" "budget: one check"
  assert_eq 0 "$(sleep_count)" "budget: no wait"
  assert_line_eq "$RUN_STDOUT" "::warning::Seetrex is not admitting new repositories right now (429); the next push will try again: nothing was scanned or sent." \
    "budget: the warning"
  _assert_nothing_scanned_nor_sent "budget"
}

test_intent_check_unregistered_tells_the_first_push_pins_this_branch() {
  # INTENT: a check answered registered: false (no record of this repository
  # yet) lets the run go on, and says once, in the log and the summary, that
  # an accepted push makes this branch the one Seetrex records; a registered
  # repository gets no such line.
  # CONTEXT: task T-C1a; the server's check does not provision anything, and
  # the first push pins the run's ref (the server's check).
  # EXPIRES IF: the server stops pinning the first push's branch.
  setup_case
  set_check_response 200 "$FIXTURES_CHECK/resp-check-unregistered.json"
  set_api_response 200 "$FIXTURES_CHECK/resp-200.json"
  run_action
  assert_rc 0
  assert_line_eq "$RUN_STDOUT" "$L_CHECK_UNREGISTERED" "unregistered: the line in the log"
  assert_line_eq "$GITHUB_STEP_SUMMARY" "$L_CHECK_UNREGISTERED" "unregistered: the line in the summary"
  assert_eq 1 "$(api_call_count)" "unregistered: the push was sent"
  assert_line_eq "$RUN_STDOUT" "Seetrex recorded this push." "unregistered: recorded"

  setup_case
  set_check_response 200 "$FIXTURES_CHECK/resp-check-200.json"
  set_api_response 200 "$FIXTURES_CHECK/resp-200.json"
  run_action
  assert_rc 0
  assert_file_not_contains "$RUN_STDOUT" "has no record of this repository" "registered: no such line"
  assert_eq 1 "$(api_call_count)" "registered: the push was sent"
}

test_intent_check_answer_not_about_this_run_stops() {
  # INTENT: a 200 to the check that is not {requested: "check", registered:
  # <boolean>, repo_slug: "gh-<this repository's id>"} stops the run with
  # exit 1 and a fixed line, before the scan, with no retry: an answer about
  # another request, with a registered that is not a boolean, about another
  # repository, with a key the server does not send, or a JSON value that is
  # not an object is not a permission to send this one's documents.
  # Only a 200 that is not JSON at all counts as an outage (retries, soft).
  # CONTEXT: task T-C1a, exit table of the plan (a proxy or a stale cache
  # could answer 200 JSON that is not Seetrex's answer to this check).
  # EXPIRES IF: the server changes the check's answer.
  local kind
  for kind in repin yes other-slug extra-key array null number string; do
    setup_case
    case "$kind" in
      repin) jq -n --arg s "gh-$TEST_REPO_ID" '{repo_slug: $s, requested: "repin", registered: true}' > "$CASE_DIR/c.json" ;;
      yes) jq -n --arg s "gh-$TEST_REPO_ID" '{repo_slug: $s, requested: "check", registered: "yes"}' > "$CASE_DIR/c.json" ;;
      other-slug) cp "$FIXTURES_CHECK/resp-check-other-slug.json" "$CASE_DIR/c.json" ;;
      extra-key) jq -n --arg s "gh-$TEST_REPO_ID" '{repo_slug: $s, requested: "check", registered: true, extra: 1}' > "$CASE_DIR/c.json" ;;
      array) printf '[]\n' > "$CASE_DIR/c.json" ;;
      null) printf 'null\n' > "$CASE_DIR/c.json" ;;
      number) printf '1\n' > "$CASE_DIR/c.json" ;;
      string) printf '"check"\n' > "$CASE_DIR/c.json" ;;
    esac
    set_check_response 200 "$CASE_DIR/c.json"
    set_api_response 200 "$FIXTURES_CHECK/resp-200.json"
    run_action
    assert_rc 1
    assert_line_eq "$RUN_STDOUT" "$L_CHECK_UNREADABLE" "$kind: the fixed line"
    assert_eq 1 "$(check_call_count)" "$kind: one check"
    assert_eq 0 "$(sleep_count)" "$kind: no wait"
    _assert_nothing_scanned_nor_sent "$kind"
  done
}

test_intent_control_requests_and_dry_run_send_no_check() {
  # INTENT: the check belongs to a live push only: a dry run (with or without
  # propose) sends nothing at all, and a repin or close request sends its
  # own literal body and no check (a check would answer 401 exactly when a
  # repin is needed).
  # CONTEXT: task T-C1a, plan D1 (check skipped for control requests and
  # dry-run) and fact 6 (a check must never precede repin).
  # EXPIRES IF: the server stops answering {"check":true}.
  local what
  setup_case
  run_action dry-run=true
  assert_rc 0
  assert_eq 0 "$(check_call_count)" "dry run: no check"
  assert_eq 0 "$(token_call_count)" "dry run: no token"
  assert_eq "download" "$(_call_kinds)" "dry run: the download only"
  reset_logs
  run_action dry-run=true propose=true
  assert_rc 0
  assert_eq 0 "$(check_call_count)" "dry run with propose: no check"
  assert_eq 0 "$(token_call_count)" "dry run with propose: no token"
  for what in repin close; do
    setup_case
    set_api_response 200 "$FIXTURES_CHECK/resp-control.json"
    run_action "request-$what=true"
    assert_rc 0
    assert_eq 0 "$(check_call_count)" "$what: no check"
    assert_eq "token push" "$(_call_kinds)" "$what: one token, one control request"
    assert_eq "{\"$what\":true}" "$(curl_call 2 body)" "$what: its own body"
  done
}

test_intent_push_uses_a_fresh_token_after_the_check() {
  # INTENT: a live run asks for a token for the check and a fresh one for the
  # push, in this order: download, token, check, token, push; the check
  # comes after the download (a local failure never contacts Seetrex) and
  # before the scan (Trivy runs after it).
  # CONTEXT: task T-C1a, plan (one token for check and push was discarded:
  # the scan can outlast the token's life); the check spends the push's own
  # rate arms, so it is sent once per run.
  # EXPIRES IF: the server stops answering {"check":true}.
  local c p
  setup_case
  set_api_response 200 "$FIXTURES_CHECK/resp-200.json"
  run_action
  assert_rc 0
  assert_eq "download token check token push" "$(_call_kinds)" "the order of the requests"
  if ! trivy_ran; then fail "the scan did not run after the check"; fi
  c="$(check_calls)"
  p="$(push_calls)"
  assert_line_eq "$(curl_call_dir "$p")/headers" "Authorization: Bearer $FAKE_JWT" "the push carries a JWT"
  assert_line_eq "$(curl_call_dir "$c")/headers" "Authorization: Bearer $FAKE_JWT" "the check carries a JWT"
}
