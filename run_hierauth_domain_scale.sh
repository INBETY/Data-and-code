#!/usr/bin/env bash
# Stage A: fixed-depth logical-domain scalability (8, 16, 32 domains).
# Creates three fresh scenario namespaces on the existing ledger, then runs
# read-only benchmarks. No reset, re-deployment, npm changes or deletions.
set -euo pipefail
umask 077
WS="$HOME/caliper-workspace"
EX="$HOME/hierauth-experiment"
cd "$WS"
CLI="./node_modules/.bin/caliper"
NETWORK="networks/hierauthNetwork.yaml"
for file in "$NETWORK" "$EX/scripts/prepare-scenario.sh" "$EX/scripts/check-scenario.sh"; do
    test -r "$file" || { echo "ERROR: missing $file"; exit 1; }
done
test -x "$CLI"
test "$("$CLI" --version)" = "0.7.0" || { echo "ERROR: expected Caliper 0.7.0"; exit 1; }
grep -Eq '^[[:space:]]*-[[:space:]]*id:[[:space:]]*hierauth[[:space:]]*$' "$NETWORK" ||
    { echo "ERROR: hierauth contract not configured"; exit 1; }
for c in orderer.example.com peer0.org1.example.com peer0.org2.example.com; do
    test "$(docker inspect --format '{{.State.Running}}' "$c")" = "true" ||
        { echo "ERROR: $c is not running. Do not reset the network."; exit 1; }
done

mkdir -p logs
ROOT=$(mktemp -d "$WS/logs/hierauth-scale-A-$(date +%Y%m%d_%H%M%S)-XXXXXX")
REL="${ROOT#"$WS"/}"
TOKEN="$(date +%m%d%H%M%S)${ROOT##*-}"
mkdir -p "$ROOT/traces"
echo "Output directory: $ROOT"

cat > "$ROOT/workload.js" <<'JS'
'use strict';
const fs = require('fs');
const path = require('path');
const {WorkloadModuleBase} = require('@hyperledger/caliper-core');

const csv = fields => fields.map(v =>
    '"' + String(v ?? '').replace(/"/g, '""') + '"').join(',') + '\n';

class StateScale extends WorkloadModuleBase {
    async initializeWorkloadModule(...args) {
        await super.initializeWorkloadModule(...args);
        const a = this.roundArguments;
        if (!/^[A-Za-z0-9_-]+$/.test(a.scenarioId) ||
            !/^r[123]-n(8|16|32)-(warmup|measured)$/.test(a.tag) ||
            Number(a.depth) !== 4 || ![8,16,32].includes(Number(a.domainCount))) {
            throw new Error('Unexpected experiment arguments');
        }
        this.sequence = 0;
        const dir = path.join(__dirname, 'traces');
        fs.mkdirSync(dir, {recursive: true});
        this.trace = path.join(dir,
            `${a.tag}-worker${this.workerIndex}-pid${process.pid}-${Date.now()}.csv`);
        fs.writeFileSync(this.trace, csv([
            'tag','scenario','domains','depth','sequence','startedEpochMs',
            'completedEpochMs','clientElapsedMs','txStatus','allowed','reason',
            'lca','sourceDepth','targetDepth','stateReads','error'
        ]), {flag: 'wx'});
        console.log(`[TRACE_INIT] ${this.trace}`);
    }

    async submitTransaction() {
        const a = this.roundArguments;
        const sequence = ++this.sequence;
        const started = Date.now();
        const t0 = process.hrtime.bigint();
        let finished, elapsed, result, decision, txStatus = '', error = '';
        try {
            result = await this.sutAdapter.sendRequests({
                contractId: 'hierauth',
                contractFunction: 'EvaluateAuthorizationState',
                contractArguments: [
                    a.scenarioId, 'U_SRC4_0', 'TARGET', 'CS_TARGET',
                    'DATA_TARGET', 'ROOT', '["A","B"]', '0', '4102444800'
                ],
                readOnly: true
            });
            finished = Date.now();
            elapsed = Number(process.hrtime.bigint() - t0) / 1e6;
            const status = Array.isArray(result) ? result[0] : result;
            if (!status || typeof status.GetResult !== 'function' ||
                typeof status.GetStatus !== 'function') {
                throw new Error('No usable Caliper TxStatus returned');
            }
            txStatus = String(status.GetStatus());
            if (txStatus.toLowerCase() !== 'success') {
                throw new Error(`Caliper TxStatus: ${txStatus}`);
            }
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
                decision.scenario !== a.scenarioId || decision.phase !== 'combined' ||
                decision.nearestCommonParent !== 'ROOT' ||
                Number(decision.sourceDepth) !== 4 ||
                Number(decision.targetDepth) !== 1 ||
                !Number.isInteger(decision.stateReads) || decision.stateReads < 1) {
                throw new Error('Unexpected authorization response: ' + JSON.stringify(decision));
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
            fs.appendFileSync(this.trace, csv([
                a.tag, a.scenarioId, a.domainCount, a.depth, sequence, started,
                finished, elapsed.toFixed(3), txStatus, decision?.allowed,
                decision?.reason, decision?.nearestCommonParent,
                decision?.sourceDepth, decision?.targetDepth,
                decision?.stateReads, error
            ]));
        }
    }

    async cleanupWorkloadModule() {
        console.log(`[TRACE_CLEANUP] ${this.trace} submitted=${this.sequence}`);
        await super.cleanupWorkloadModule();
    }
}
module.exports.createWorkloadModule = () => new StateScale();
JS
cat > "$ROOT/summarize.py" <<'PY'
import csv, math, statistics as st, sys
from pathlib import Path

root = Path(sys.argv[1])
last_rep = int(sys.argv[2])
with (root/'manifest.csv').open(newline='', encoding='utf8') as f:
    manifest = {int(r['domains']):r['scenario'] for r in csv.DictReader(f)}
assert set(manifest) == {8,16,32}
def p95(values):
    return sorted(values)[math.ceil(.95*len(values))-1]

def caliper_rows(rep):
    found = {}
    for line in (root/f'caliper-r{rep}.log').read_text(errors='replace').splitlines():
        line = line.strip()
        if not line.startswith('|'):
            continue
        vals = [x.strip() for x in line.strip('|').split('|')]
        if len(vals) == 8 and vals[0].startswith(f'r{rep}-n'):
            try:
                found[vals[0]] = (int(vals[1]), int(vals[2]), float(vals[3]),
                                  float(vals[4]), float(vals[5]), float(vals[6]), float(vals[7]))
            except ValueError:
                continue
    return found

fields = [
    'repeat','domains','depth','users','scenario','round','requested',
    'recorded','authorization_ok','caliper_succ','caliper_fail',
    'target_tps','send_tps','throughput_tps','caliper_avg_ms',
    'client_min_ms','client_mean_ms','client_median_ms','client_p95_ms',
    'client_max_ms','state_reads_min','state_reads_max','validation'
]
data = []
pooled = {8:[],16:[],32:[]}
valid = True
for rep in range(1,last_rep+1):
    results = caliper_rows(rep)
    for n in [8,16,32]:
        for stage, expected, rate in [('warmup',10,1),('measured',200,5)]:
            tag = f'r{rep}-n{n}-{stage}'
            rows, populated = [], 0
            for f in sorted((root/'traces').glob(f'{tag}-worker*.csv')):
                with f.open(newline='',encoding='utf8') as stream:
                    chunk = list(csv.DictReader(stream))
                populated += bool(chunk)
                rows.extend(chunk)
            good = []
            for row in rows:
                try:
                    if (row['tag'] == tag and row['scenario'] == manifest[n] and
                        int(row['domains']) == n and int(row['depth']) == 4 and
                        row['txStatus'].lower() == 'success' and row['allowed'] == 'true' and
                        row['reason'] == 'OK' and row['lca'] == 'ROOT' and
                        row['sourceDepth'] == '4' and row['targetDepth'] == '1' and
                        int(row['stateReads']) > 0 and not row['error'] and
                        math.isfinite(float(row['clientElapsedMs'])) and
                        float(row['clientElapsedMs']) >= 0):
                        good.append(row)
                except (ValueError, KeyError):
                    pass
            c = results.get(tag)
            try:
                seqs = {int(r['sequence']) for r in rows}
            except (ValueError,KeyError):
                seqs = set()
            passed = (populated == 1 and len(rows) == len(good) == expected and
                      seqs == set(range(1,expected+1)) and c is not None and
                      c[0] == expected and c[1] == 0)
            valid &= passed
            times = [float(r['clientElapsedMs']) for r in good]
            reads = [int(r['stateReads']) for r in good]
            if passed and stage == 'measured':
                pooled[n].extend(times)
            row = [rep,n,4,2*n,manifest[n],stage,expected,len(rows),len(good),
                   c[0] if c else '',c[1] if c else '',rate,
                   c[2] if c else '',c[6] if c else '',round(c[5]*1000,3) if c else '',
                   round(min(times),3) if times else '',
                   round(st.mean(times),3) if times else '',
                   round(st.median(times),3) if times else '',
                   round(p95(times),3) if times else '',
                   round(max(times),3) if times else '',
                   min(reads) if reads else '',max(reads) if reads else '',
                   'PASS' if passed else 'FAIL']
            data.append(dict(zip(fields,row)))
            print(f'{tag}: recorded={len(rows)}/{expected} authorized={len(good)} '
                  f'caliper={c[0:2] if c else "missing"} '
                  f'mean_ms={row[16]} p95_ms={row[18]} validation={row[-1]}')
            if not passed:
                for r in rows:
                    if r.get('error'):
                        print('  example error:',r['error'])
                        break

with (root/'per_round.csv').open('w',newline='',encoding='utf8') as f:
    w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(data)

if valid and last_rep == 3:
    aggregate_fields = ['domains','depth','users','repeats','measured_requests',
                        'mean_of_round_means_ms','sd_of_round_means_ms',
                        'pooled_median_ms','pooled_p95_ms','pooled_max_ms',
                        'mean_throughput_tps','mean_send_tps','state_reads_min','state_reads_max']
    print('\n===== Final domain-count summary (measured rounds only) =====')
    with (root/'by_domain.csv').open('w',newline='',encoding='utf8') as f:
        w=csv.writer(f); w.writerow(aggregate_fields)
        for n in [8,16,32]:
            group=[r for r in data if r['domains']==n and r['round']=='measured']
            times=pooled[n]
            means=[r['client_mean_ms'] for r in group]
            out=[n,4,2*n,len(group),len(times),round(st.mean(times),3),
                 round(st.stdev(means),3),round(st.median(times),3),
                 round(p95(times),3),round(max(times),3),
                 round(st.mean(r['throughput_tps'] for r in group),3),
                 round(st.mean(r['send_tps'] for r in group),3),
                 min(r['state_reads_min'] for r in group),max(r['state_reads_max'] for r in group)]
            w.writerow(out)
            print(f'N={n}: {len(times)} verified queries, mean={out[5]} ms, '
                  f'P95={out[8]} ms, throughput={out[10]} TPS, '
                  f'stateReads={out[12]}..{out[13]}')
    print('CAMPAIGN_VALIDATION=PASS')
else:
    print('ROUND_VALIDATION=' + ('PASS' if valid else 'FAIL'))
sys.exit(0 if valid else 2)
PY
node --check "$ROOT/workload.js"
node -e 'const m=require(process.argv[1]); if(typeof m.createWorkloadModule!=="function") process.exit(1)' "$ROOT/workload.js"
python3 -m py_compile "$ROOT/summarize.py"
{
    date -Is
    echo "CPUs: $(nproc)"
    free -h
    uptime
    node --version
    "$CLI" --version
    docker ps --format 'table {{.Names}}\t{{.Status}}'
} | tee "$ROOT/environment.txt"

# Keep previous reports and configuration untouched.
if [[ -f report.html ]]; then cp -p report.html "$ROOT/report-before-campaign.html"; fi

echo 'domains,depth,users,scenario' > "$ROOT/manifest.csv"
# Pre-seed all topologies before timing any query, so global ledger contents
# remain fixed during the benchmark (logical namespace size, not physical DB size).
for n in 8 16 32; do
    sid="n${n}d4a${TOKEN}"
    echo "===== Create fresh logical scenario: $sid ====="
    bash "$EX/scripts/prepare-scenario.sh" "$sid" "$n" 4 2 \
        2>&1 | tee "$ROOT/seed-n${n}.log"
    bash "$EX/scripts/check-scenario.sh" "$sid" 4 \
        2>&1 | tee "$ROOT/preflight-n${n}.log"
    python3 - "$ROOT" "$n" "$sid" <<'PY'
from pathlib import Path
import json,sys
root,n,sid=Path(sys.argv[1]),int(sys.argv[2]),sys.argv[3]
def read_object(filename, key):
    for line in reversed((root/filename).read_text().splitlines()):
        try:
            obj=json.loads(line.strip())
            if isinstance(obj,dict) and key in obj: return obj
        except ValueError:
            pass
    raise SystemExit(f'No expected JSON object in {filename}')
m=read_object(f'seed-n{n}.log','domainCount')
q=read_object(f'preflight-n{n}.log','allowed')
if not (m['id']==sid and m['domainCount']==n and m['maxDepth']==4 and
        m['usersPerDomain']==2 and len(m['domainIds'])==n and
        len(m['usersByDomain'])==n and all(len(v)==2 for v in m['usersByDomain'].values()) and
        q['scenario']==sid and q['allowed'] is True and q['reason']=='OK' and
        q['nearestCommonParent']=='ROOT' and q['sourceDepth']==4 and q['targetDepth']==1):
    raise SystemExit(f'Preflight failed for {sid}')
print(f'Validated {n} domains, {n*2} registered users, authorized query; stateReads={q["stateReads"]}')
PY
    echo "$n,4,$((n*2)),$sid" >> "$ROOT/manifest.csv"
done

# Generate three independent Caliper launches, rotating order across repeats.
# Each condition has a separate 10-request warmup and 200 measured requests.
python3 - "$ROOT" "$REL" <<'PY'
import csv,sys
from pathlib import Path
root,rel=Path(sys.argv[1]),sys.argv[2]
with (root/'manifest.csv').open() as f:
    sids={int(r['domains']):r['scenario'] for r in csv.DictReader(f)}
for rep, order in enumerate([[8,16,32],[16,32,8],[32,8,16]],1):
    lines=[
        'test:',f'  name: hierauth-domain-scale-r{rep}',
        '  description: Fixed-depth logical-domain authorization state query',
        '  workers:', '    number: 1','  rounds:'
    ]
    for n in order:
        for stage,tx,tps in [('warmup',10,1),('measured',200,5)]:
            tag=f'r{rep}-n{n}-{stage}'
            lines.extend([
                f'    - label: {tag}',f'      txNumber: {tx}',
                '      rateControl:','        type: fixed-rate','        opts:',f'          tps: {tps}',
                '      workload:',f'        module: {rel}/workload.js','        arguments:',
                f'          tag: {tag}',f'          scenarioId: {sids[n]}',
                f'          domainCount: {n}','          depth: 4'
            ])
    (root/f'benchmark-r{rep}.yaml').write_text('\n'.join(lines)+'\n')
PY

VM_PID=""
stop_monitor() {
    if [[ -n "$VM_PID" ]]; then
        kill "$VM_PID" 2>/dev/null || true
        wait "$VM_PID" 2>/dev/null || true
        VM_PID=""
    fi
}
trap stop_monitor EXIT
if command -v vmstat >/dev/null 2>&1; then
    vmstat 1 > "$ROOT/vmstat.txt" &
    VM_PID=$!
fi
for rep in 1 2 3; do
    echo "===== Caliper repeat $rep of 3 ====="
    set +e
    "$CLI" launch manager \
        --caliper-workspace "$WS" \
        --caliper-networkconfig "$NETWORK" \
        --caliper-benchconfig "$REL/benchmark-r${rep}.yaml" \
        --caliper-report-path "$REL/report-r${rep}.html" \
        --caliper-flow-only-test 2>&1 | tee "$ROOT/caliper-r${rep}.log"
    rc=${PIPESTATUS[0]}
    set -e
    echo "Caliper exit status (repeat $rep): $rc"
    if [[ "$rc" -ne 0 || ! -f "$ROOT/report-r${rep}.html" ]]; then
        echo "ERROR: benchmark or report failed; previous logs retained at $ROOT"
        exit 2
    fi
    python3 "$ROOT/summarize.py" "$ROOT" "$rep" | tee "$ROOT/summary.txt"
done
stop_monitor

if [[ -s "$ROOT/vmstat.txt" ]]; then
    # Discard first sample (since boot); columns 7/8 = swap in/out,
    # 15 = idle, 16 = I/O wait (standard Linux vmstat layout).
    awk 'NR>3 && $1 ~ /^[0-9]+$/ {
        n++; if($7>0||$8>0) sw++; if($16>maxwa) maxwa=$16;
        if($15<10) busy++;
    } END {
        if(n) printf "VM samples=%d active_swap_samples=%d max_iowait_pct=%d idle_below_10pct_samples=%d\n",n,sw,maxwa,busy
    }' "$ROOT/vmstat.txt" | tee "$ROOT/resource-summary.txt"
fi
echo "===== Campaign finished; review resource record before drawing conclusions ====="
echo "Final output: $ROOT"
echo "Measured results: $ROOT/by_domain.csv"
echo "All rounds: $ROOT/per_round.csv"
