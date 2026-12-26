#!/usr/bin/env bash
# Orchestration only; this calls the existing compiled DNS engine.
# No production writes, private repository access, raw artifact uploads, or log publication.
set -euo pipefail
umask 077
: "${DNS_AI_ENGINE:?Set absolute path of compiled engine}"
: "${DNS_AI_ROOT:?Set isolated runtime directory}"
: "${GH_TOKEN:?Set read-only public GitHub token for donor lookup}"
: "${GITHUB_RUN_ID:?Set run ID}"
: "${GITHUB_RUN_ATTEMPT:?Set run attempt}"
CONTROL_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
cd "$DNS_AI_ROOT"
ENGINE="$(realpath "$DNS_AI_ENGINE")"
test -x "$ENGINE"
test ! -e generated
for f in hosts health.json resilience.json ip-waitlist.json ip-registry.json candidate-rotation.json history.json; do
  test -s "previous/$f"
done
test -s config/domains.txt
# Extend only the isolated restored config; stage_public persists it encrypted.
python3 "$CONTROL_DIR/apply_service_scope.py" --config config
export DNS_PROBE_BUDGET_PATH="$DNS_AI_ROOT/network-budget.sqlite"
export DNS_PROBE_BUDGET_LIMIT=240
export AUDIT_RETAINED="${AUDIT_RETAINED:-true}"

# Find and download upstream hosts
python - <<'PY'
import json, os, urllib.request
from urllib.parse import urlsplit
class SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urlsplit(req.full_url), urlsplit(newurl)
        if (new.scheme, new.hostname, new.port) != (old.scheme, old.hostname, old.port) or new.username is not None or new.password is not None:
            raise RuntimeError("Unexpected upstream redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)
opener = urllib.request.build_opener(SameOriginRedirect())
api = "https://api.github.com/repos/Noktomezo/RussiaFancyLists"
headers = {
    'Authorization': 'Bearer ' + os.environ['GH_TOKEN'],
    'Accept': 'application/vnd.github+json',
    'User-Agent': 'Dns-AI-Updater',
}
def get_json(url):
    request = urllib.request.Request(url, headers=headers)
    with opener.open(request, timeout=30) as response:
        return json.load(response)
# Pin the donor to one immutable commit for the entire update.
commit = get_json(api + "/commits/main")["sha"]
if len(commit) != 40 or any(ch not in "0123456789abcdef" for ch in commit):
    raise SystemExit("Invalid upstream commit SHA")
tree = get_json(api + "/git/trees/" + commit + "?recursive=1")
paths = [x["path"] for x in tree["tree"]
         if x["type"] == "blob" and x["path"].split("/")[-1] == "smart-no-crutch.hosts"]
if len(paths) != 1 or tree.get("truncated"):
    raise SystemExit("Upstream path is ambiguous or missing")
from urllib.parse import quote
url = "https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/" + commit + "/" + quote(paths[0])
request = urllib.request.Request(url, headers={"User-Agent": "Dns-AI-Updater"})
with opener.open(request, timeout=30) as response:
    data = response.read(2_000_001)
if not data or len(data) > 2_000_000:
    raise SystemExit("Invalid upstream size")
with open("source.hosts", "wb") as output:
    output.write(data)
# A second immutable snapshot is needed before admitting changes.
parent = get_json(api + "/commits/" + commit).get("parents", [])
if not parent:
    raise SystemExit("Upstream has no previous snapshot")
prior_sha = parent[0]["sha"]
if len(prior_sha) != 40 or any(c not in "0123456789abcdef" for c in prior_sha):
    raise SystemExit("Invalid upstream parent SHA")
prior_tree = get_json(api + "/git/trees/" + prior_sha + "?recursive=1")
prior_paths = [x["path"] for x in prior_tree["tree"]
               if x["type"] == "blob" and x["path"].split("/")[-1] == "smart-no-crutch.hosts"]
if len(prior_paths) != 1 or prior_tree.get("truncated"):
    raise SystemExit("Previous upstream file missing or ambiguous")
prior_url = "https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/" + prior_sha + "/" + quote(prior_paths[0])
with opener.open(urllib.request.Request(prior_url, headers={"User-Agent": "Dns-AI-Updater"}), timeout=30) as response:
    prior_data = response.read(2_000_001)
if not prior_data or len(prior_data) > 2_000_000:
    raise SystemExit("Invalid prior donor snapshot")
with open("donor-prior.hosts", "wb") as output:
    output.write(prior_data)
print("Pinned donor comparison SHA:", prior_sha)
import hashlib
with open("source.meta.json", "w", encoding="utf-8") as meta:
    json.dump({"commit": commit, "sha256": hashlib.sha256(data).hexdigest(),
               "bytes": len(data), "path": paths[0]}, meta)
print("Pinned donor commit:", commit)
print("Source bytes:", len(data), "SHA256:", hashlib.sha256(data).hexdigest())
PY

unset GH_TOKEN

# Engine step 6
"$ENGINE" generate source.hosts --defer-required-validation
# Validate generated artifact parity and format
"$ENGINE" check_artifacts generated/hosts generated/adguard.txt
# Save complete pre-staging donor snapshot for independent waiting pool
cp generated/hosts generated/raw-donor.hosts
# Build unique IP registry from published, waiting and archived records
"$ENGINE" ip_registry --donor generated/raw-donor.hosts --published previous/hosts --waitlist previous/ip-waitlist.json --health previous/health.json --prior-registry previous/ip-registry.json --output generated/ip-registry.json

# Discover unique donor IP candidates without automatic admission
"$ENGINE" donor_ip_discovery --donor generated/hosts --published previous/hosts --output generated/donor-ip-discovery.json
# Experimentally check new donor IPs against other services (read-only)
"$ENGINE" cross_service_discovery --donor generated/hosts --published previous/hosts --output generated/cross-service.json
# Collect bounded ASN/RPKI evidence before deciding new IPs
"$ENGINE" ip_intelligence --candidate generated/raw-donor.hosts --previous previous/hosts --output generated/ip-intelligence.json
# Collect optional independent IP reputation evidence
audit=()
if [[ "$AUDIT_RETAINED" == "true" || ! -s previous/ip-registry.json ]]; then audit+=(--audit-retained); fi
# Retained audits prioritize actual client IPs, preserving engine candidate classes.
if [[ ${#audit[@]} -gt 0 ]]; then
  client_hosts="${DNS_AI_CLIENT_HOSTS:-previous/hosts}"
  [[ -f "$client_hosts" ]] || client_hosts=previous/hosts
  python3 "$CONTROL_DIR/security_audit.py" prioritize --registry generated/ip-registry.json --published "$client_hosts"
fi
"$ENGINE" fetch_reputation --candidate generated/raw-donor.hosts --previous previous/hosts --registry generated/ip-registry.json --output generated/auto-reputation.json "${audit[@]}"

# Query ThreatFox for exact IP IOC evidence
audit=()
if [[ "$AUDIT_RETAINED" == "true" || ! -s previous/ip-registry.json ]]; then audit+=(--audit-retained); fi
"$ENGINE" fetch_threatfox --candidate generated/raw-donor.hosts --previous previous/hosts --registry generated/ip-registry.json --output generated/threatfox-reputation.json "${audit[@]}"

# Aggregate three independent reputation providers for reporting
"$ENGINE" merge_reputation_telemetry --reputation generated/auto-reputation.json --threatfox generated/threatfox-reputation.json --output generated/merged-reputation.json
# Assess reviewed and automatic IP reputation evidence
"$ENGINE" ip_reputation --automatic generated/merged-reputation.json --output generated/ip-reputation.json
# Stage newly validated IPs without waiting for another donor cycle
"$ENGINE" stage_donor --candidate generated/hosts --previous previous/hosts --prior-donor donor-prior.hosts --validation-report generated/merged-reputation.json --hosts-output generated/hosts --adguard-output generated/adguard.txt --report generated/staging.json
"$ENGINE" check_artifacts generated/hosts generated/adguard.txt

# Verify full-capacity IP candidates for persistent waiting pool
"$ENGINE" ip_waitlist --donor generated/raw-donor.hosts --prior-donor donor-prior.hosts --published previous/hosts --previous-state previous/ip-waitlist.json --intelligence generated/ip-intelligence.json --reputation generated/ip-reputation.json --state-output generated/ip-waitlist.json --report-output generated/ip-waitlist-report.json

# Decide verified DNS changes, preserve old working addresses
# Validate the actual static input contract before invoking the compiled decision.
for f in config/required-domains.txt config/services.json config/ip-denylist.json previous/hosts previous/health.json generated/hosts generated/ip-intelligence.json generated/ip-reputation.json generated/staging.json source.meta.json; do
  if [[ ! -r "$f" || ! -f "$f" ]]; then
    printf 'Missing declared input: %s\n' "$f"
    exit 1
  fi
done
runner=()
# Diagnostic trace remains on the ephemeral runner, never an artifact or raw log.
if [[ "${DNS_AI_DIAGNOSTIC:-false}" == true ]] && command -v strace >/dev/null && strace -qq -o /dev/null true; then
  runner=(strace -f -qq -e trace=%file -s 256 -o "$RUNNER_TEMP/decision-filetrace.log")
fi
"${runner[@]}" "$ENGINE" decision_engine --candidate generated/hosts --previous previous/hosts --state previous/health.json --required config/required-domains.txt --run-id "$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" --intelligence generated/ip-intelligence.json --reputation generated/ip-reputation.json --staging generated/staging.json --output generated

# Safely replace persistent broken IPs from verified same-domain reserve
"$ENGINE" reserve_failover --output generated --waitlist generated/ip-waitlist.json --resilience previous/resilience.json --decision generated/decision.json --network-report generated/network-report.json --previous previous/hosts --health generated/health.json --intelligence generated/ip-intelligence.json --reputation generated/ip-reputation.json

# Reject unlogged DNS removals, duplicates or unverified additions
"$ENGINE" feed_integrity --previous previous/hosts --current generated/hosts --decision generated/decision.json --output generated/feed-integrity.json
# Reconcile waiting queue against final published mappings
"$ENGINE" reconcile_waitlist --hosts generated/hosts --previous previous/hosts --state generated/ip-waitlist.json --report generated/ip-waitlist-report.json --decision generated/decision.json --audit generated/waitlist-reconciliation.json
# Reconcile final IP lifecycle against validated published DNS and history
"$ENGINE" ip_registry --donor generated/raw-donor.hosts --published generated/hosts --waitlist generated/ip-waitlist.json --health generated/health.json --prior-registry generated/ip-registry.json --output generated/ip-registry.json
"$ENGINE" enrich_ip_registry --registry generated/ip-registry.json --reputation generated/merged-reputation.json --verdict generated/ip-reputation.json --previous previous/ip-registry.json

# Validate final DNS files
"$ENGINE" check_artifacts generated/hosts generated/adguard.txt
"$ENGINE" validate_feed --candidate generated/hosts --previous previous/hosts --report generated/network-report.json

# Deduplicate and budget published IP and service probes
"$ENGINE" run_monitoring_probes --hosts generated/hosts --output-dir generated --previous previous/resilience.json
# Evaluate independent published-IP continuity without changing DNS
"$ENGINE" resilience_watch --hosts generated/hosts --previous previous/resilience.json --ip-report generated/ip-infrastructure.json --matrix-report generated/service-ip-matrix.json --rolling-pairs generated/rolling-pairs.json --run-id "$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" --state-output generated/resilience.json --report-output generated/resilience-report.json
# Compare donor snapshots and record candidate transitions
"$ENGINE" candidate_rotation_history --current source.hosts --previous donor-prior.hosts --active generated/hosts --waitlist generated/ip-waitlist.json --resilience generated/resilience.json --prior previous/candidate-rotation.json --output generated/candidate-rotation.json
# Verify shared HTTPS request accounting
"$ENGINE" runtime_budget --output generated/shared-network-budget.json

# Build private dashboard and GitHub Actions summary
"$ENGINE" monitor_dashboard --decision generated/decision.json --output generated/monitoring --history previous/history.json --checks generated/network-report.json --existing-audit generated/rolling-audit.json --reputation-report generated/merged-reputation.json --ripe-report generated/ip-intelligence.json --infrastructure-report generated/ip-infrastructure.json --service-ip-report generated/service-ip-matrix.json --donor-inventory generated/donor-ip-discovery.json --resilience-report generated/resilience-report.json --cross-service-report generated/cross-service.json --probe-budget-report generated/probe-budget.json --waitlist-report generated/ip-waitlist-report.json --failover-report generated/failover-report.json --feed-integrity-report generated/feed-integrity.json --ip-registry-report generated/ip-registry.json --published-hosts generated/hosts --pair-history generated/resilience.json

"$ENGINE" check_artifacts generated/hosts generated/adguard.txt --denylist config/ip-denylist.json
"$ENGINE" export_public --report generated/monitoring/latest.json --output public-preview
