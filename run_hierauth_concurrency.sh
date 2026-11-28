#!/usr/bin/env bash
# Experiment C: read-only authorization load / worker scaling.
# Uses the successful Experiment B scenario; no ledger writes or network lifecycle commands.
set -Eeuo pipefail

WS="${HIERAUTH_WORKSPACE:-$HOME/caliper-workspace}"
PROJECT="${HIERAUTH_PROJECT:-$HOME/hierauth-experiment}"
SCENARIO="${HIERAUTH_SCENARIO:-n32d4b1126104546y2xf5N}"
CALIPER="$WS/node_modules/.bin/caliper"
NETWORK="$WS/networks/hierauthNetwork.yaml"
CHECK="$PROJECT/scripts/check-scenario.sh"

for cmd in python3 node vmstat timeout; do command -v "$cmd" >/dev/null || { echo "Missing command: $cmd"; exit 1; }; done
[[ -x "$CALIPER" && -f "$NETWORK" && -f "$CHECK" ]] || { echo "Missing existing Caliper or hierauth configuration."; exit 1; }
cd "$WS"
mkdir -p logs
OUT="$(mktemp -d "$WS/logs/hierauth-scale-C-$(date +%Y%m%d_%H%M%S)-XXXXXX")"
mkdir -p "$OUT/traces"
exec > >(tee -a "$OUT/campaign.log") 2>&1
echo "Output directory: $OUT"
date -Is
echo "CPUs: $(nproc)"
free -h
uptime
node --version
"$CALIPER" --version
echo "Existing read-only scenario: $SCENARIO"
cp "$NETWORK" "$OUT/network-config.snapshot.yaml"

echo "===== Read-only preflight ====="
bash "$CHECK" "$SCENARIO" 4 | tee "$OUT/preflight.json"
python3 - "$OUT/preflight.json" "$SCENARIO" <<'PY'
import sys,json
s=json.load(open(sys.argv[1]))
expected={"allowed":True,"reason":"OK","phase":"combined","scenario":sys.argv[2],
          "nearestCommonParent":"ROOT","sourceDepth":4,"targetDepth":1,"stateReads":11}
for k,v in expected.items():
    if s.get(k)!=v: raise SystemExit(f"PREFLIGHT FAIL: {k}: {s.get(k)!r} != {v!r}")
print("PREFLIGHT=PASS")
PY

cat > "$OUT/workload.js" <<'JS'
'use strict';
const fs = require('fs');
const path = require('path');
const {WorkloadModuleBase} = require('@hyperledger/caliper-core');

function decode(raw) {
    if (ArrayBuffer.isView(raw)) {
        raw = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength).toString('utf8');
    } else if (raw instanceof ArrayBuffer) {
        raw = Buffer.from(raw).toString('utf8');
    } else if (Array.isArray(raw) && raw.every(v => Number.isInteger(v) && v >= 0 && v <= 255)) {
        raw = Buffer.from(raw).toString('utf8');
    }
    if (typeof raw === 'string' && /^(?:[0-9]{1,3},)+[0-9]{1,3}$/.test(raw.trim())) {
        const bytes = raw.trim().split(',').map(Number);
        if (bytes.every(v => v >= 0 && v <= 255)) raw = Buffer.from(bytes).toString('utf8');
    }
    if (typeof raw !== 'string') throw new Error('Unexpected response payload type');
    return JSON.parse(raw);
}
const fields = ['label','scenario','workers','target_tps','worker','seq',
    'start_ms','finish_ms','elapsed_ms','rpc_status','allowed','reason','lca',
    'source_depth','target_depth','state_reads','verified','error'];
const cell = x => '"' + String(x ?? '').replace(/"/g,'""').replace(/[\r\n]+/g,' ') + '"';
class ConcurrentWorkload extends WorkloadModuleBase {
    async initializeWorkloadModule(...args) {
        await super.initializeWorkloadModule(...args);
        const a = this.roundArguments;
        this.seq = 0;
        this.file = path.join(a.traceDir, `${a.label}-worker${this.workerIndex}-pid${process.pid}-${Date.now()}.csv`);
        fs.writeFileSync(this.file, fields.join(',')+'\n', {flag:'wx'});
        console.log(`[TRACE_INIT] ${this.file}`);
    }
    async submitTransaction() {
        const a = this.roundArguments, seq = ++this.seq;
        const call = {contractId:'hierauth', contractFunction:'EvaluateAuthorizationState',
            readOnly:true, contractArguments:[a.scenarioId,'U_SRC4_0','TARGET','CS_TARGET',
                'DATA_TARGET','ROOT','["A","B"]','0','4102444800']};
        const started = Date.now(), t0 = process.hrtime.bigint();
        let elapsed, finished, result, d = {}, rpc = '', err = '', valid = false;
        try {
            result = await this.sutAdapter.sendRequests(call);
            elapsed = Number(process.hrtime.bigint()-t0)/1e6;
            finished = Date.now();
            const status = Array.isArray(result) ? result[0] : result;
            if (!status || typeof status.GetResult !== 'function') throw new Error('Missing TxStatus result');
            rpc = typeof status.GetStatus === 'function' ? String(status.GetStatus()) : 'unknown';
            if (rpc !== 'unknown' && rpc.toLowerCase() !== 'success') throw new Error(`RPC status ${rpc}`);
            d = decode(status.GetResult());
            if (!d || typeof d !== 'object') throw new Error('Invalid decision object');
            valid = d.allowed === true && d.reason === 'OK' && d.phase === 'combined'
                && d.scenario === a.scenarioId && d.nearestCommonParent === 'ROOT'
                && d.sourceDepth === 4 && d.targetDepth === 1 && d.stateReads === 11;
            if (!valid) err = 'Unexpected authorization decision: '+JSON.stringify(d);
        } catch(e) {
            if (elapsed === undefined) elapsed = Number(process.hrtime.bigint()-t0)/1e6;
            if (finished === undefined) finished = Date.now();
            err = String(e.message || e);
            valid = false;
            if (!d || typeof d !== 'object') d = {};
        } finally {
            const row = [a.label,a.scenarioId,a.workers,a.targetTps,this.workerIndex,seq,
                started,finished,elapsed.toFixed(3),rpc,d.allowed,d.reason,
                d.nearestCommonParent,d.sourceDepth,d.targetDepth,d.stateReads,valid,err];
            fs.appendFileSync(this.file,row.map(cell).join(',')+'\n');
        }
        // Keep failures in independent traces; Caliper records its own RPC status.
        // If the adapter threw, rethrow after recording to preserve Caliper's failure semantics.
        if (result === undefined) throw new Error(err || 'Missing result');
        return result;
    }
    async cleanupWorkloadModule() {
        console.log(`[TRACE_CLEANUP] ${this.file} submitted=${this.seq}`);
        await super.cleanupWorkloadModule();
    }
}
module.exports.createWorkloadModule = () => new ConcurrentWorkload();
module.exports.decode = decode;
JS

node --check "$OUT/workload.js"
node - "$OUT/workload.js" <<'JS'
const assert = require('assert');
const m = require(process.argv[2]);
const s = '{"allowed":true,"stateReads":11}';
const bytes = Buffer.from(s);
for (const value of [s,bytes,new Uint8Array(bytes),String(new Uint8Array(bytes)),Array.from(bytes)]) {
    assert.deepStrictEqual(m.decode(value),JSON.parse(s));
}
assert.strictEqual(typeof m.createWorkloadModule,'function');
console.log('JSON_DECODER_SELF_TEST=PASS');
JS

# JSON is a valid YAML representation. All paths and trace arguments are explicit.
python3 - "$OUT" "$SCENARIO" <<'PY'
import csv,json,sys
from pathlib import Path
out=Path(sys.argv[1]); sid=sys.argv[2]
manifest=[]
worker_orders=[[1,2,4],[2,4,1],[4,1,2]]
rate_orders=[[5,10,20,40,80],[20,40,80,5,10],[80,5,10,20,40]]
for r,worder in enumerate(worker_orders,1):
    for w in worder:
        run=f"r{r}-w{w}"
        cfg={"test":{"name":f"hierauth-C-{run}",
             "description":"Read-only logical-domain authorization load test",
             "workers":{"number":w},"rounds":[]}}
        for rate in rate_orders[r-1] if w==4 else [20]:
            for phase,seconds in [("warmup",8),("measured",40)]:
                label=f"{run}-t{rate}-{phase}"
                count=rate*seconds
                assert count%w==0
                cfg["test"]["rounds"].append({
                    "label":label,"txNumber":count,
                    "rateControl":{"type":"fixed-rate","opts":{"tps":rate}},
                    "workload":{"module":str(out/"workload.js"),"arguments":{
                        "label":label,"scenarioId":sid,"workers":w,"targetTps":rate,
                        "traceDir":str(out/"traces")}}})
                manifest.append(dict(run=run,repeat=r,workers=w,target_tps=rate,
                    phase=phase,label=label,expected=count,scenario=sid))
        (out/f"benchmark-{run}.yaml").write_text(json.dumps(cfg,indent=2)+'\n')
with (out/"manifest.csv").open('w',newline='') as f:
    writer=csv.DictWriter(f,fieldnames=list(manifest[0])); writer.writeheader(); writer.writerows(manifest)
print("CONFIG_VALIDATION=PASS")
print("Measured rounds:",sum(m["phase"]=="measured" for m in manifest))
print("Expected measured queries:",sum(m["expected"] for m in manifest if m["phase"]=="measured"))
PY

cat > "$OUT/summarize.py" <<'PY'
import csv, glob, math, re, statistics, sys
from collections import Counter, defaultdict
from pathlib import Path
out=Path(sys.argv[1])
def read(p):
    with open(p,newline='') as f: return list(csv.DictReader(f))
def write(p, rows, keys):
    with open(p,'w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=keys); w.writeheader(); w.writerows(rows)
def fnum(x): return round(x,3)
def p95(x): return sorted(x)[math.ceil(.95*len(x))-1] if x else None
def parse_report(path):
    result={}
    if not path.exists(): return result
    for line in path.read_text(errors='replace').splitlines():
        line=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',line).strip()
        if not line.startswith('|'): continue
        cells=[x.strip() for x in line.strip('|').split('|')]
        if len(cells)!=8: continue
        try:
            label=cells[0]; succ=int(cells[1]); fail=int(cells[2])
            result[label]=(succ,fail,float(cells[3]),float(cells[7]))
        except ValueError: continue
    return result
manifest=read(out/'manifest.csv')
rounds=[]; pooled=defaultdict(list); reports={}
run_ok={}
for m in manifest:
    run=m['run']
    if run in reports: continue
    log=out/f'caliper-{run}.log'
    reports[run]=parse_report(log)
    txt=log.read_text(errors='replace') if log.exists() else ''
    counts=[tuple(map(int,x)) for x in re.findall(r'Total rounds:\s*(\d+)\.\s*Successful rounds:\s*(\d+)\.\s*Failed rounds:\s*(\d+)',txt)]
    expected=sum(q['run']==run for q in manifest)
    run_ok[run]=bool(counts and counts[-1]==(expected,expected,0) and (out/f'report-{run}.html').is_file())
for m in manifest:
    run=m['run']; label=m['label']; n=int(m['expected']); w=int(m['workers'])
    files=list((out/'traces').glob(f'{label}-worker*-pid*.csv'))
    rows=[]; problems=[]
    for p in files:
        try: rows.extend(read(p))
        except Exception as e: problems.append(f'trace read error {p.name}: {e}')
    counts=Counter(); seen=set(); times=[]; all_times=[]; starts=[]; ends=[]; verified=0
    for row in rows:
        try:
            wi=int(row['worker']); seq=int(row['seq']); key=(wi,seq)
            if key in seen: problems.append('duplicate worker/sequence')
            seen.add(key); counts[wi]+=1
            if row['label']!=label or row['scenario']!=m['scenario'] or int(row['workers'])!=w or int(row['target_tps'])!=int(m['target_tps']):
                problems.append('trace metadata mismatch')
            elapsed=float(row['elapsed_ms']); a=int(row['start_ms']); b=int(row['finish_ms'])
            if not math.isfinite(elapsed) or elapsed<0 or b<a: raise ValueError('bad timing')
            all_times.append(elapsed); starts.append(a); ends.append(b)
            if row['verified']=='true':
                if (row['allowed'],row['reason'],row['lca'],row['source_depth'],row['target_depth'],row['state_reads'])!=('true','OK','ROOT','4','1','11'):
                    problems.append('inconsistent verified result')
                else: verified+=1; times.append(elapsed)
            elif row['verified']!='false': problems.append('invalid verified flag')
        except Exception as e: problems.append(f'invalid trace row: {e}')
    if len(rows)!=n: problems.append(f'trace count {len(rows)}/{n}')
    if counts!=Counter({i:n//w for i in range(w)}): problems.append(f'worker counts {dict(counts)}')
    for i,c in counts.items():
        if any((i,j) not in seen for j in range(1,c+1)): problems.append('missing sequence')
    report=reports[run].get(label)
    if report is None: problems.append('Caliper row missing')
    elif report[0]+report[1]!=len(rows): problems.append('Caliper/trace total mismatch')
    if report is not None and verified>report[0]: problems.append('verified count exceeds Caliper successes')
    if not run_ok[run]: problems.append('run incomplete or report missing')
    span=(max(ends)-min(starts))/1000 if starts else 0
    rec=dict(m,recorded=len(rows),verified=verified,unverified=len(rows)-verified,
             verified_pct=fnum(100*verified/len(rows)) if rows else None,
             caliper_success=report[0] if report else None,caliper_fail=report[1] if report else None,
             send_tps=report[2] if report else None,throughput_tps=report[3] if report else None,
             verified_goodput_tps=fnum(verified/span) if span>0 else None,
             mean_verified_ms=fnum(statistics.mean(times)) if times else None,
             p95_verified_ms=fnum(p95(times)) if times else None,
             max_verified_ms=fnum(max(times)) if times else None,
             mean_all_attempt_ms=fnum(statistics.mean(all_times)) if all_times else None,
             p95_all_attempt_ms=fnum(p95(all_times)) if all_times else None,
             trace_validation='PASS' if not problems else 'FAIL',
             validation_notes='; '.join(dict.fromkeys(problems)))
    rounds.append(rec)
    if m['phase']=='measured' and not problems:
        pooled[(w,int(m['target_tps']))].append((rec,times,all_times))
    print(f"{label}: {len(rows)}/{n} recorded, verified={verified}, mean={rec['mean_verified_ms']} ms, "
          f"P95={rec['p95_verified_ms']} ms, send={rec['send_tps']} TPS, "
          f"throughput={rec['throughput_tps']} TPS, trace_validation={rec['trace_validation']}")
write(out/'per_round.csv',rounds,list(rounds[0]))
groups=[]
for (w,rate), data in sorted(pooled.items()):
    rs=[x[0] for x in data]; t=[v for x in data for v in x[1]]; a=[v for x in data for v in x[2]]
    n=sum(x['recorded'] for x in rs); verified=sum(x['verified'] for x in rs)
    means=[statistics.mean(x[1]) for x in data if x[1]]
    rec=dict(workers=w,target_tps=rate,valid_repeats=len(rs),recorded=n,
             verified=verified,unverified=n-verified,verified_pct=fnum(100*verified/n),
             caliper_success=sum(x['caliper_success'] for x in rs),
             caliper_fail=sum(x['caliper_fail'] for x in rs),
             mean_send_tps=fnum(statistics.mean(x['send_tps'] for x in rs)),
             mean_throughput_tps=fnum(statistics.mean(x['throughput_tps'] for x in rs)),
             mean_verified_goodput_tps=fnum(statistics.mean(x['verified_goodput_tps'] for x in rs)),
             pooled_mean_verified_ms=fnum(statistics.mean(t)) if t else None,
             pooled_p95_verified_ms=fnum(p95(t)) if t else None,
             pooled_max_verified_ms=fnum(max(t)) if t else None,
             repeat_mean_sd_ms=fnum(statistics.stdev(means)) if len(means)>1 else None,
             pooled_mean_all_attempt_ms=fnum(statistics.mean(a)) if a else None,
             pooled_p95_all_attempt_ms=fnum(p95(a)) if a else None)
    groups.append(rec)
keys=list(groups[0]) if groups else ['workers','target_tps','valid_repeats']
write(out/'by_load.csv',groups,keys)
print('\n===== Final concurrency/load summary (measured rounds only) =====')
for x in groups:
    print(f"W={x['workers']} target={x['target_tps']} TPS: repeats={x['valid_repeats']}/3, "
          f"verified={x['verified']}/{x['recorded']}, mean={x['pooled_mean_verified_ms']} ms, "
          f"P95={x['pooled_p95_verified_ms']} ms, send={x['mean_send_tps']} TPS, "
          f"throughput={x['mean_throughput_tps']} TPS, verified goodput={x['mean_verified_goodput_tps']} TPS")
ok=all(x['trace_validation']=='PASS' for x in rounds) and len(groups)==7 and all(x['valid_repeats']==3 for x in groups)
auth=all(x['recorded']==x['verified'] and x['recorded']>0 for x in rounds)
print('CAMPAIGN_VALIDATION='+('PASS' if ok else 'FAIL'))
print('ALL_AUTHORIZED='+('YES' if auth else 'NO'))
print('Final output:',out)
print('Measured results:',out/'by_load.csv')
print('All rounds:',out/'per_round.csv')
sys.exit(0 if ok and auth else 2)
PY

# Start VM monitoring; do not affect the Fabric network.
vmstat 1 > "$OUT/vmstat.txt" &
MON_PID=$!
cleanup() { kill "$MON_PID" 2>/dev/null || true; wait "$MON_PID" 2>/dev/null || true; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Run in manifest order; keep every raw trace and report.
mapfile -t RUNS < <(python3 - "$OUT/manifest.csv" <<'PY'
import csv,sys
with open(sys.argv[1]) as f:
    print('\n'.join(dict.fromkeys(row['run'] for row in csv.DictReader(f))))
PY
)
for run in "${RUNS[@]}"; do
    echo "===== $run ====="
    date -Is
    # A timeout also prevents runaway load tests on resource-constrained VMs.
    set +e
    timeout --signal=TERM --kill-after=30s 900s "$CALIPER" launch manager \
       --caliper-workspace "$WS" \
       --caliper-networkconfig "$NETWORK" \
       --caliper-benchconfig "$OUT/benchmark-$run.yaml" \
       --caliper-flow-only-test \
       --caliper-report-path "$OUT/report-$run.html" \
       2>&1 | tee "$OUT/caliper-$run.log"
    rc=${PIPESTATUS[0]}
    set -e
    if [[ "$rc" != 0 || ! -s "$OUT/report-$run.html" ]] || ! grep -Eq 'Failed rounds: 0\.' "$OUT/caliper-$run.log"; then
        echo "Run incomplete (exit=$rc). Preserving all data and stopping further load."
        break
    fi
    # Validate that the existing authorization scenario is still unchanged.
    bash "$CHECK" "$SCENARIO" 4 > "$OUT/postflight-$run.json"
    python3 - "$OUT/postflight-$run.json" "$SCENARIO" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
assert d.get("allowed") is True and d.get("reason")=="OK" and d.get("scenario")==sys.argv[2] and d.get("nearestCommonParent")=="ROOT" and d.get("stateReads")==11
PY
done
cleanup
trap - EXIT
python3 "$OUT/summarize.py" "$OUT"
