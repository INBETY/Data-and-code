#!/usr/bin/env bash
# Read-only diagnostic of the existing hierauth Caliper experiment.
# No npm install, network management, chaincode deployment, or ledger writes.
set -euo pipefail

WS="$HOME/caliper-workspace"
cd "$WS"
CLI="./node_modules/.bin/caliper"
NETWORK="networks/hierauthNetwork.yaml"
test -x "$CLI" || { echo "ERROR: local Caliper not found"; exit 1; }
test -r "$NETWORK" || { echo "ERROR: hierauth network configuration not found"; exit 1; }
grep -Eq '^[[:space:]]*-[[:space:]]*id:[[:space:]]*hierauth[[:space:]]*$' "$NETWORK" ||
    { echo "ERROR: hierauth contract entry not found"; exit 1; }

mkdir -p logs
RUN_DIR=$(mktemp -d "$WS/logs/hierauth-diagnostic-$(date +%Y%m%d_%H%M%S)-XXXXXX")
RUN_REL="${RUN_DIR#"$WS"/}"
echo "Diagnostic output: $RUN_DIR"

cat > "$RUN_DIR/workload.js" <<'JS'
'use strict';
const fs = require('fs');
const path = require('path');
const { WorkloadModuleBase } = require('@hyperledger/caliper-core');

const csv = fields => fields.map(v =>
    '"' + String(v ?? '').replace(/"/g, '""') + '"').join(',') + '\n';

class Diagnostic extends WorkloadModuleBase {
    async initializeWorkloadModule(...args) {
        await super.initializeWorkloadModule(...args);
        const a = this.roundArguments;
        if (a.scenarioId !== 'n16d4r1' || Number(a.depth) !== 4 ||
            !['warmup','measured'].includes(a.tag)) {
            throw new Error('Unexpected diagnostic arguments');
        }
        this.sequence = 0;
        this.trace = path.join(__dirname,
            `${a.tag}-worker${this.workerIndex}-pid${process.pid}-${Date.now()}.csv`);
        fs.writeFileSync(this.trace, csv([
            'sequence','startedEpochMs','completedEpochMs','clientElapsedMs',
            'txStatus','allowed','reason','lca','sourceDepth','targetDepth',
            'stateReads','statusCreated','statusFinal','error'
        ]), {flag: 'wx'});
        console.log(`[HIERAUTH_TRACE_INIT] ${this.trace}`);
    }

    async submitTransaction() {
        const sequence = ++this.sequence;
        const started = Date.now();
        const t0 = process.hrtime.bigint();
        let finished, elapsed, result, status, decision;
        let txStatus = '', error = '', statusCreated = '', statusFinal = '';
        try {
            result = await this.sutAdapter.sendRequests({
                contractId: 'hierauth',
                contractFunction: 'EvaluateAuthorizationState',
                contractArguments: [
                    'n16d4r1', 'U_SRC4_0', 'TARGET', 'CS_TARGET',
                    'DATA_TARGET', 'ROOT', '["A","B"]', '0', '4102444800'
                ],
                readOnly: true
            });
            finished = Date.now();
            elapsed = Number(process.hrtime.bigint() - t0) / 1e6;
            status = Array.isArray(result) ? result[0] : result;
            if (!status || typeof status.GetResult !== 'function' ||
                typeof status.GetStatus !== 'function') {
                throw new Error('No usable Caliper TxStatus returned');
            }
            txStatus = String(status.GetStatus());
            if (typeof status.GetTimeCreate === 'function')
                statusCreated = status.GetTimeCreate();
            if (typeof status.GetTimeFinal === 'function')
                statusFinal = status.GetTimeFinal();
            if (txStatus.toLowerCase() !== 'success')
                throw new Error(`Caliper TxStatus: ${txStatus}`);
            const payload = status.GetResult();
            if (Buffer.isBuffer(payload) || payload instanceof Uint8Array)
                decision = JSON.parse(Buffer.from(payload).toString('utf8'));
            else if (typeof payload === 'string')
                decision = JSON.parse(payload);
            else if (payload && typeof payload === 'object')
                decision = payload;
            else
                throw new Error('Missing authorization payload');
            if (decision.allowed !== true || decision.reason !== 'OK' ||
                decision.nearestCommonParent !== 'ROOT' ||
                Number(decision.sourceDepth) !== 4 ||
                Number(decision.targetDepth) !== 1 ||
                Number(decision.stateReads) !== 11) {
                throw new Error('Unexpected authorization result: ' + JSON.stringify(decision));
            }
            return result;
        } catch (e) {
            error = e && e.message ? e.message : String(e);
            throw e;
        } finally {
            if (elapsed === undefined) {
                finished = Date.now();
                elapsed = Number(process.hrtime.bigint() - t0) / 1e6;
            }
            // Record completed attempts immediately; do not rely on cleanup
            // or an environment variable. File I/O is outside elapsedMs.
            fs.appendFileSync(this.trace, csv([
                sequence, started, finished, elapsed.toFixed(3),
                txStatus, decision?.allowed, decision?.reason,
                decision?.nearestCommonParent, decision?.sourceDepth,
                decision?.targetDepth, decision?.stateReads,
                statusCreated, statusFinal, error
            ]));
        }
    }

    async cleanupWorkloadModule() {
        console.log(`[HIERAUTH_TRACE_CLEANUP] ${this.trace} submitted=${this.sequence}`);
        await super.cleanupWorkloadModule();
    }
}
module.exports.createWorkloadModule = () => new Diagnostic();
JS

cat > "$RUN_DIR/summarize.py" <<'PY'
import csv, math, statistics, sys
from pathlib import Path

root = Path(sys.argv[1])
valid = True
print("\n===== Independent authorization trace summary =====")
for tag, expected in [('warmup', 10), ('measured', 60)]:
    files = sorted(root.glob(f'{tag}-worker*-pid*.csv'))
    rows = []
    populated = 0
    for f in files:
        with f.open(newline='', encoding='utf-8') as stream:
            data = list(csv.DictReader(stream))
        rows.extend(data)
        populated += bool(data)
    good = [r for r in rows if r['txStatus'].lower() == 'success'
            and r['allowed'] == 'true' and r['reason'] == 'OK'
            and r['lca'] == 'ROOT' and r['sourceDepth'] == '4'
            and r['targetDepth'] == '1' and r['stateReads'] == '11'
            and not r['error']]
    print(f"\n[{tag}] files={len(files)} recorded={len(rows)}/{expected} authorization_ok={len(good)} errors={len(rows)-len(good)}")
    if good:
        ms = sorted(float(r['clientElapsedMs']) for r in good)
        ordered = sorted(good, key=lambda r: int(r['sequence']))
        p95 = ms[math.ceil(0.95 * len(ms))-1]
        print(f"client_ms min={ms[0]:.3f} mean={statistics.mean(ms):.3f} median={statistics.median(ms):.3f} p95={p95:.3f} max={ms[-1]:.3f}")
        print(f"first_submitted_ms={ordered[0]['clientElapsedMs']} last_submitted_ms={ordered[-1]['clientElapsedMs']}")
    for r in rows:
        if r not in good:
            print(f"Unexpected result: sequence={r['sequence']} status={r['txStatus']} reason={r['reason']} error={r['error']}")
            break
    if populated != 1 or len(rows) != expected or len(good) != expected:
        valid = False
    elif {int(r['sequence']) for r in rows} != set(range(1, expected+1)):
        valid = False
        print("ERROR: sequence numbers are incomplete or duplicated.")
print("\nTRACE_VALIDATION=" + ('PASS' if valid else 'FAIL'))
sys.exit(0 if valid else 2)
PY

cat > "$RUN_DIR/benchmark.yaml" <<YAML
test:
  name: hierauth-16d4-diagnostic
  description: Read-only authorization diagnostic with per-request tracing
  workers:
    number: 1
  rounds:
    - label: hierauth-warmup
      txNumber: 10
      rateControl:
        type: fixed-rate
        opts:
          tps: 1
      workload:
        module: ${RUN_REL}/workload.js
        arguments:
          tag: warmup
          scenarioId: n16d4r1
          depth: 4
    - label: hierauth-measured
      txNumber: 60
      rateControl:
        type: fixed-rate
        opts:
          tps: 5
      workload:
        module: ${RUN_REL}/workload.js
        arguments:
          tag: measured
          scenarioId: n16d4r1
          depth: 4
YAML

node --check "$RUN_DIR/workload.js"
node -e 'const m=require(process.argv[1]); if(typeof m.createWorkloadModule!=="function") process.exit(1)' "$RUN_DIR/workload.js"

{
    echo "===== Environment before benchmark ====="
    date -Is
    echo "CPU count: $(nproc)"
    free -h
    uptime
    node --version
    "$CLI" --version
} | tee "$RUN_DIR/environment.txt"

if [[ -f report.html ]]; then
    cp -p report.html "$RUN_DIR/report-before-diagnostic.html"
fi

VM_PID=""
stop_vmstat() {
    if [[ -n "$VM_PID" ]]; then
        kill "$VM_PID" 2>/dev/null || true
        wait "$VM_PID" 2>/dev/null || true
        VM_PID=""
    fi
}
trap stop_vmstat EXIT
if command -v vmstat >/dev/null 2>&1; then
    vmstat 1 > "$RUN_DIR/vmstat.txt" &
    VM_PID=$!
fi

echo "===== Warmup: 10 requests at 1 TPS; measured: 60 requests at 5 TPS ====="
set +e
"$CLI" launch manager \
    --caliper-workspace "$WS" \
    --caliper-networkconfig "$NETWORK" \
    --caliper-benchconfig "$RUN_REL/benchmark.yaml" \
    --caliper-report-path "$RUN_REL/report.html" \
    --caliper-flow-only-test \
    2>&1 | tee "$RUN_DIR/caliper.log"
RC=${PIPESTATUS[0]}
set -e
stop_vmstat

set +e
python3 "$RUN_DIR/summarize.py" "$RUN_DIR" 2>&1 | tee "$RUN_DIR/summary.txt"
TRACE_RC=${PIPESTATUS[0]}
set -e

echo "Caliper exit status: $RC"
echo "Trace summary exit status: $TRACE_RC"
echo "Output directory: $RUN_DIR"
if [[ -f "$RUN_DIR/report.html" ]]; then
    echo "Diagnostic HTML report: $RUN_DIR/report.html"
else
    echo "WARNING: diagnostic HTML report not found at the requested path"
fi
if [[ "$RC" -ne 0 || "$TRACE_RC" -ne 0 ]]; then
    echo "Diagnostic incomplete. Keep the logs; do not deploy or reset Fabric."
    exit 2
fi
test -f "$RUN_DIR/report.html"
echo "Diagnostic complete. Review measured latency and vmstat before scaling."
