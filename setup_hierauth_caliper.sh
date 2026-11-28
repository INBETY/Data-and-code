#!/usr/bin/env bash
# Prepare a separate Hyperledger Caliper 0.7.0 smoke test for hierauth.
# This script only creates files in ~/caliper-workspace. It does not start/stop
# Fabric, invoke chaincode, install packages, or launch a benchmark.
set -euo pipefail

WS="${HOME}/caliper-workspace"
SOURCE_WORKLOAD="${HOME}/hierauth-experiment/caliper/workload/hierauth-state.js"
SOURCE_NETWORK="${WS}/networks/networkConfig.yaml"
TARGET_NETWORK="${WS}/networks/hierauthNetwork.yaml"
TARGET_WORKLOAD="${WS}/benchmarks/workload/hierauth-state.js"
TARGET_BENCH="${WS}/benchmarks/hierauth-smoke.yaml"
RUNNER="${WS}/run-hierauth-smoke.sh"

echo "===== hierauth / Caliper 0.7.0 configuration ====="

for required in "${SOURCE_WORKLOAD}" "${SOURCE_NETWORK}" "${WS}/node_modules/.bin/caliper"; do
  if [[ ! -e "$required" ]]; then
    echo "ERROR: required file not found: $required" >&2
    exit 1
  fi
done

mkdir -p "${WS}/benchmarks/workload" "${WS}/logs"

if [[ -e "${TARGET_WORKLOAD}" ]]; then
  if ! cmp -s "${SOURCE_WORKLOAD}" "${TARGET_WORKLOAD}"; then
    echo "ERROR: ${TARGET_WORKLOAD} already exists and differs from the source." >&2
    echo "Please review it rather than silently overwriting it." >&2
    exit 1
  fi
  echo "Workload already exists and matches the source; keeping it."
else
  cp -p "${SOURCE_WORKLOAD}" "${TARGET_WORKLOAD}"
  echo "Created: ${TARGET_WORKLOAD}"
fi

# Insert hierauth next to basic while retaining all existing network settings,
# including connection profiles and relative paths.
python3 - "${SOURCE_NETWORK}" "${TARGET_NETWORK}" <<'PY'
from pathlib import Path
import re
import sys
import os

source = Path(sys.argv[1])
target = Path(sys.argv[2])
raw = source.read_text(encoding="utf-8")

if re.search(r'^\s*(start|end)\s*:', raw, flags=re.M):
    raise SystemExit(
        "ERROR: network config contains a start/end field. "
        "Review network management actions before continuing."
    )
if not re.search(r'^\s*-\s*channelName:\s*mychannel\s*$', raw, flags=re.M):
    raise SystemExit("ERROR: cannot confirm the expected channel mychannel.")

if target.exists():
    existing = target.read_text(encoding="utf-8")
    if not re.search(r'^\s*-\s*id:\s*hierauth\s*$', existing, flags=re.M):
        raise SystemExit("ERROR: hierauthNetwork.yaml exists but is missing hierauth. No overwrite.")
    print(f"Keeping existing network config: {target}")
else:
    pattern = r'^([ \t]*)-\s*id:\s*basic\s*$'
    matches = list(re.finditer(pattern, raw, flags=re.M))
    if re.search(r'^\s*-\s*id:\s*hierauth\s*$', raw, flags=re.M):
        altered = raw
    elif len(matches) == 1:
        match = matches[0]
        altered = raw[:match.end()] + "\n" + match.group(1) + "- id: hierauth" + raw[match.end():]
    else:
        raise SystemExit("ERROR: cannot find one unambiguous 'basic' contract entry.")
    target.write_text(altered, encoding="utf-8")
    os.chmod(target, 0o600)
    print(f"Created: {target}")
PY

# Do not overwrite the user's existing benchmark.
if [[ -e "${TARGET_BENCH}" ]]; then
  echo "Existing benchmark preserved: ${TARGET_BENCH}"
  if ! grep -q 'scenarioId: n16d4r1' "${TARGET_BENCH}"; then
    echo "ERROR: existing benchmark does not match n16d4r1; review it." >&2
    exit 1
  fi
else
  cat > "${TARGET_BENCH}" <<'YAML'
test:
  name: hierauth-16d4-smoke
  description: Read-only hierarchical authorization smoke test
  workers:
    number: 1
  rounds:
    - label: hierauth-state-query
      txNumber: 60
      rateControl:
        type: fixed-rate
        opts:
          tps: 5
      workload:
        module: benchmarks/workload/hierauth-state.js
        arguments:
          scenarioId: n16d4r1
          depth: 4
          method: EvaluateAuthorizationState
YAML
  echo "Created: ${TARGET_BENCH}"
fi

# Create a separate, explicitly-run benchmark runner that retains old reports.
if [[ -e "${RUNNER}" ]]; then
  echo "Existing runner preserved: ${RUNNER}"
else
  cat > "${RUNNER}" <<'BASH'
#!/usr/bin/env bash
# Launch the hierauth read-only Caliper smoke test. Does not manage Fabric.
set -euo pipefail
cd "${HOME}/caliper-workspace"
stamp="$(date +%Y%m%d_%H%M%S)"
mkdir -p logs
if [[ -f report.html ]]; then
  cp -p report.html "report-before-hierauth-${stamp}.html"
fi
echo "===== Running hierauth read-only smoke test: 60 requests / 1 worker / 5 TPS ====="
set +e
HIERAUTH_TRACE=1 ./node_modules/.bin/caliper launch manager \
  --caliper-workspace . \
  --caliper-networkconfig networks/hierauthNetwork.yaml \
  --caliper-benchconfig benchmarks/hierauth-smoke.yaml \
  --caliper-flow-only-test \
  2>&1 | tee "logs/hierauth-smoke-${stamp}.log"
rc=${PIPESTATUS[0]}
set -e
echo "Caliper exit status: ${rc}"
echo "Log: ${HOME}/caliper-workspace/logs/hierauth-smoke-${stamp}.log"
if [[ ${rc} -eq 0 && -f report.html ]]; then
  cp -p report.html "report-hierauth-${stamp}.html"
  echo "Report saved as report-hierauth-${stamp}.html"
fi
exit "${rc}"
BASH
  chmod 755 "${RUNNER}"
  echo "Created: ${RUNNER}"
fi

cd "${WS}"
echo
echo "===== Validate configuration ====="
node --check benchmarks/workload/hierauth-state.js
node -e "const m=require('./benchmarks/workload/hierauth-state.js'); if(typeof m.createWorkloadModule !== 'function') process.exit(1); console.log('Workload factory: OK')"
./node_modules/.bin/caliper --version
grep -A 3 'contracts:' networks/hierauthNetwork.yaml
echo
echo "===== Setup finished; NO benchmark has run ====="
echo "To run later: bash ${RUNNER}"
