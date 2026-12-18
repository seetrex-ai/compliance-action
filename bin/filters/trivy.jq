# bin/filters/trivy.jq -- reduces Trivy's JSON report to the shape the
# Seetrex server parses, before it leaves the runner.
#
# Invocation (bin/run.sh):
#   jq -c -f "$GITHUB_ACTION_PATH/bin/filters/trivy.jq" < trivy.raw.json > trivy.json
# No --arg. Input: one Trivy JSON report. Output: one compact JSON object.
# A non-object input, or `Results`/`Vulnerabilities` that are neither an
# array nor null/absent, is an error (jq exits non-zero): the server would
# refuse them too, and mapping over an object would make one acceptable.
#
# Output shape (plan section 3 step 12), reproducing what the server re-serializes
# from the Seetrex server's Trivy report reader:
#   SchemaVersion   optional number, no skip      -> null if absent
#   CreatedAt       optional string, skipped      -> only if non-null
#   Results         list, null/absent -> []
#     Target          optional string             -> null if absent
#     Vulnerabilities list, null/absent -> []
#       VulnerabilityID string (required)         verbatim
#       PkgName         optional string           -> null if absent
#       Severity        string (required)         verbatim
#       PublishedDate   optional string           -> null if absent
#       FixedVersion    optional string           -> null if absent
# Everything else is dropped: Metadata (Author, Committer, CommitMsg, ...),
# ArtifactName, ArtifactType, Class, Type, PkgID, InstalledVersion, Title,
# Description, ... The server's reader ignores unknown keys, so the
# dropped keys never mattered to it.

def list_or_empty($what):
  if . == null then []
  elif type == "array" then .
  else error("trivy.jq: \($what) is neither an array nor null")
  end;

if type != "object" then
  error("trivy.jq: the Trivy report is not a JSON object")
else
  {SchemaVersion: .SchemaVersion}
  + (if .CreatedAt != null then {CreatedAt: .CreatedAt} else {} end)
  + {Results: (.Results | list_or_empty("Results") | map(
      {Target: .Target,
       Vulnerabilities: (.Vulnerabilities | list_or_empty("Vulnerabilities") | map(
         {VulnerabilityID, PkgName, Severity, PublishedDate, FixedVersion}))}))}
end
