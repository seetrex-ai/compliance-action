# bin/filters/summary_full.jq -- the job summary of `summary: full`, written
# from a 200 answer of the push route.
#
# Invocation (bin/run.sh), only after a 200 whose body is valid JSON:
#   jq -r -f "$GITHUB_ACTION_PATH/bin/filters/summary_full.jq" < resp.json >> "$GITHUB_STEP_SUMMARY"
# No --arg: the legend is copied from the answer itself. Output: markdown.
#
# Rules (plan section 3 step 18, REPLAN:625):
#   - reads `.results` and `.skipped` only, NEVER `.record` (the record is the
#     artifact; its copy of `results` is not what the summary shows);
#   - the result of an obligation is its `status`; `outcome` is shown only
#     for `status == "current"`, never `last_verdict.outcome` of a
#     `not_current` one (a stale verdict must not read as the current one);
#   - the legend is printed verbatim from `.results.legend`;
#   - each `skipped` value gets a fixed sentence, and its name is echoed only
#     if it matches ^[a-z_]{1,64}$; any other value gets one generic line;
#   - every other datum echoed from the answer (ruleset id, outcome, dates,
#     the sentence and the fields of a reason) is printed only if it matches
#     a closed pattern, else "(unreadable)": the summary is markdown, and
#     nothing in it may come out as markup;
#   - the title, the CRA source and the file that documents each obligation
#     come from the static map below, keyed by ruleset id; an id the map does
#     not know is still listed (through its closed pattern), never dropped;
#   - `reasons` are printed for a `current` obligation whose outcome is not
#     SATISFIED only (their fixed sentence and the fields the rule reads),
#     never those under `last_verdict`; nothing of a pushed document is in
#     them (server side, the catalogue's own strings);
#   - `applies_from` and `reasons` are optional: an answer without them
#     (server 0.1.40) renders without those parts.
# Server shapes (the Seetrex push answer): the response (`skipped` absent
# when empty), its results, each obligation and its state (`status` in
# current | not_current | no_verdict | not_documented | no_event; `outcome`
# only at the top level of `current`, `last_verdict` in `not_current`), the
# verdict seen, the legend, the record (never read here), and the skipped
# values `sbom_within_tolerance` and `vuln_scan`. `no_event`, `applies_from`
# and `reasons` are described in section «The answer» of its documentation.

# The match must span the whole string, counted, not anchored: jq's `$` also
# matches before a final newline (as in skipped_line below).
def safe($re):
  if type == "string"
     and ([match($re)] | length == 1 and .[0].offset == 0)
     and ([match($re)][0].length == length)
  then . else "(unreadable)" end;

def status_label:
  {current: "current", not_current: "not current", no_verdict: "no verdict",
   not_documented: "not documented", no_event: "no event"}[if type == "string" then . else "" end]
  // "(unknown status)";

def outcome_cell:
  if .status == "current" then (.outcome | safe("^[A-Z][A-Z_]{0,31}$"))
  else "-" end;

# The obligations of the server's map of the Action's categories, in its
# order. `source` is the ruleset's regulatory source, shortened to its main
# provisions; `reads` is the ruleset's `required` categories
# only (an optional category never makes an obligation not documented).
def obligation_map: {
  "cra-art13-vulnerability-handling":
    {title: "Vulnerability handling", source: "CRA Article 13(8)",
     reads: ["sbom", "vuln_scan"]},
  "cra-art13-third-party-components":
    {title: "Third-party components", source: "CRA Article 13(5)-(6) and Annex I, Part II, point (1)",
     reads: ["sbom", "third_party_components_report"]},
  "cra-art13-security-updates":
    {title: "Security updates", source: "CRA Article 13(8)-(9) and Annex I, Part II, point (8)",
     reads: ["security_updates_policy"]},
  "cra-annex1-access-data-protection":
    {title: "Access control and data protection", source: "CRA Annex I, Part I, point (2)(d)-(g)",
     reads: ["data_protection_report"]},
  "cra-annex1-availability-resilience":
    {title: "Availability and resilience", source: "CRA Annex I, Part I, point (2)(h)-(i)",
     reads: ["availability_resilience_report"]},
  "cra-annex1-monitoring-lifecycle":
    {title: "Monitoring and lifecycle", source: "CRA Annex I, Part I, points (2)(a) and (2)(l)-(m)",
     reads: ["monitoring_lifecycle_report"]},
  "cra-annex1-secure-config-updates":
    {title: "Secure configuration and updates", source: "CRA Annex I, Part I, point (2)(b)-(c)",
     reads: ["secure_config_report"]},
  "cra-annex1-secure-design":
    {title: "Secure design", source: "CRA Annex I, Part I, points (1) and (2)(j)-(k)",
     reads: ["secure_design_report"]},
  "cra-annex1p2-cvd-disclosure":
    {title: "Coordinated vulnerability disclosure", source: "CRA Annex I, Part II, points (4)-(6)",
     reads: ["cvd_disclosure_report"]},
  "cra-annex1p2-testing-distribution":
    {title: "Security testing and update distribution", source: "CRA Annex I, Part II, points (3) and (7)",
     reads: ["security_testing_report"]},
  "cra-annex2-user-information":
    {title: "Information and instructions for the user", source: "CRA Annex II",
     reads: ["user_information_report"]},
  "cra-art13-conformity-declaration":
    {title: "EU declaration of conformity", source: "CRA Article 13(12) and (20), Article 28 and Annex V",
     reads: ["conformity_declaration_report"]},
  "cra-art13-lifecycle-governance":
    {title: "Manufacturer governance over the product lifecycle", source: "CRA Article 13(7), (10)-(11), (14), (18)-(19) and (21)-(23)",
     reads: ["manufacturer_governance_report"]},
  "cra-art13-technical-documentation":
    {title: "Technical documentation", source: "CRA Article 13(4) and (13), Article 31 and Annex VII",
     reads: ["technical_documentation_report"]},
  "cra-art14-incident-reporting":
    {title: "Reporting of actively exploited vulnerabilities", source: "CRA Article 14(1)-(2)",
     reads: ["vulnerability_notification_report"]},
  "cra-art14-severe-incident-reporting":
    {title: "Reporting of severe incidents", source: "CRA Article 14(3)-(5)",
     reads: ["severe_incident_report"]}
};

# Categories the Action itself produces on each push (no attestation file).
def generated_label:
  {sbom: "the SBOM", vuln_scan: "the vulnerability report"}[.];

# Which file documents an obligation of the map, for a `not_documented` one.
def documented_by($entry):
  ([$entry.reads[] | select(generated_label == null)
    | "`.seetrex/attestations/\(.).json`"] | join(", ")) as $att
  | ([$entry.reads[] | generated_label | select(. != null)] | join(" and ")) as $gen
  | if $att == "" then
      "Read from \($gen) that the Action produces on each push; no attestation file documents it."
    elif $gen == "" then
      "Documented by \($att)."
    else
      "Documented by \($att), read together with \($gen) that the Action produces on each push."
    end;

def applies_from_text:
  if has("applies_from") and .applies_from != null then
    " Applies from \(.applies_from | safe("^[0-9]{4}-[0-9]{2}-[0-9]{2}$"))."
  else "" end;

# A reason's sentence is the catalogue's fixed text. It is printed as plain
# text, so its closed pattern leaves out every markdown and HTML character
# (no backtick, asterisk, underscore, pipe, angle bracket, square bracket,
# hash, slash, at sign, backslash); `www.` is refused too (GitHub autolinks it).
def sentence_text:
  safe("^[A-Za-z0-9 ,.;:()'-]{1,1024}$")
  | if test("www\\."; "i") then "(unreadable)" else . end;

# The fields of a reason, grouped by category: "`cat`: `p1`, `p2`; `cat2`: ...".
def fields_text:
  [.[] | if type == "object" then
           {c: (.category | safe("^[a-z_]{1,64}$")),
            p: (.path | safe("^[A-Za-z0-9_.\\[\\]-]{1,128}$"))}
         else {c: "(unreadable)", p: "(unreadable)"} end]
  | group_by(.c)
  | map("`\(.[0].c)`: \(map("`\(.p)`") | join(", "))")
  | join("; ");

def reason_lines:
  if type == "object" then
    "  - Reason: \(.sentence | sentence_text)",
    (.fields | if type == "array" and length > 0 then
       "    - Fields the rule reads: \(fields_text)"
     else empty end)
  else "  - Reason: (unreadable)" end;

def detail_lines:
  if type != "object" then "- (unreadable)"
  else
    (.ruleset_id | safe("^[a-z0-9][a-z0-9-]{0,63}$")) as $id
    | (if (.ruleset_id | type) == "string" then obligation_map[.ruleset_id] else null end) as $entry
    | (if .status == "current" then ", outcome \(outcome_cell)" else "" end) as $out
    | (if $entry != null
       then "- **\($entry.title)** (`\($id)`; \($entry.source))"
       elif $id == "(unreadable)" then "- `(unreadable)`"
       else "- `\($id)` (an obligation this version of the Action does not know)" end)
      + ": \(.status | status_label)\($out).\(applies_from_text)",
      (if .status == "current" and .outcome != "SATISFIED" and has("reasons") then
         (.reasons | if type == "array" and length > 0 then .[] | reason_lines
          elif type == "array" then "  - The answer gives no reason for this outcome."
          else empty end)
       elif .status == "not_documented" then
         if $entry != null then "  - \(documented_by($entry))"
         else "  - This version of the Action does not know which file documents it." end
       elif .status == "no_event" then
         "  - No event on record: nothing was evaluated, and no document is missing (see the legend)."
       else empty end)
  end;

def skipped_line:
  # Counted, not matched: jq's `$` also matches before a final newline.
  if type == "string" and length >= 1 and length <= 64 and gsub("[a-z_]"; "") == "" then
    if . == "vuln_scan" then
      "- `vuln_scan`: the vulnerability report was not read (it was over its size cap, or the Action left it out); the obligations that read it are not current."
    elif . == "sbom_within_tolerance" then
      "- `sbom_within_tolerance`: the SBOM was not recorded again; it is within tolerance of the one in force."
    else
      "- `\(.)`: a document of this category was not read."
    end
  else
    "- A document was left out for a reason this version of the Action cannot read."
  end;

def legend_line($key; $label):
  (.results.legend | if type == "object" then .[$key] else null end) as $text
  | if ($text | type) == "string" then "- **\($label)**: \($text)"
    else "- **\($label)**: (missing from the answer)" end;

def obligations:
  .results.obligations | if type == "array" then . else [] end;

"## Seetrex Compliance",
"",
if type == "object" and (.results | type) == "object" then
  "Evaluated at: \(.results.evaluated_at | safe("^[0-9A-Za-z:.+-]{1,64}$"))",
  "",
  (if .results.scan_created_at == null
   then "Scan in force created at: none readable"
   else "Scan in force created at: \(.results.scan_created_at | safe("^[0-9A-Za-z:.+-]{1,64}$"))"
   end),
  "",
  "| Obligation | Status | Outcome |",
  "|---|---|---|",
  (obligations[]
   | if type == "object" then
       "| `\(.ruleset_id | safe("^[a-z0-9][a-z0-9-]{0,63}$"))` | \(.status | status_label) | \(outcome_cell) |"
     else "| (unreadable) | (unknown status) | - |" end),
  "",
  "Obligations in detail:",
  "",
  (obligations[] | detail_lines),
  "",
  "Legend:",
  legend_line("current"; "current"),
  legend_line("not_current"; "not current"),
  legend_line("no_verdict"; "no verdict"),
  legend_line("not_documented"; "not documented"),
  # Entries of server 0.1.41 on: printed when the answer has them (or, for
  # `no_event`, when an obligation is in that status), so an answer of 0.1.40
  # gets no line for them.
  (if (.results.legend | type == "object" and has("no_event"))
      or ([obligations[] | select(type == "object" and .status == "no_event")] | length > 0)
   then legend_line("no_event"; "no event") else empty end),
  (if (.results.legend | type == "object" and has("applies_from"))
   then legend_line("applies_from"; "applies from") else empty end),
  (.skipped
   | if type == "array" and length > 0 then
       "", "Left out of this push:", (.[] | skipped_line)
     else empty end)
else
  "The answer carried no readable results."
end
