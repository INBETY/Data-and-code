#!/usr/bin/env bash
# Experiment C+: read-only authorization load boundary test.
# Derived from run_hierauth_concurrency.sh; no deployment, writes, or network restart.
# 4 workers; ascending 20..80 TPS; 3 independent manager runs per rate.
set -Eeuo pipefail
WS="${HIERAUTH_WORKSPACE:-$HOME/caliper-workspace}"
PROJECT="${HIERAUTH_PROJECT:-$HOME/hierauth-experiment}"
SCENARIO="${HIERAUTH_SCENARIO:-n32d4b1126104546y2xf5N}"
CALIPER="$WS/node_modules/.bin/caliper"
NETWORK="$WS/networks/hierauthNetwork.yaml"
CHECK="$PROJECT/scripts/check-scenario.sh"
COOLDOWN="${HIERAUTH_COOLDOWN_SECONDS:-20}"
CORE=(orderer.example.com peer0.org1.example.com peer0.org2.example.com)
for cmd in python3 node vmstat timeout docker tee tar flock; do
    command -v "$cmd" >/dev/null || { echo "Missing command: $cmd"; exit 1; }
done
[[ "$COOLDOWN" =~ ^[0-9]+$ ]] && ((COOLDOWN>=20)) || { echo "Cooldown must be at least 20 seconds."; exit 1; }
[[ -x "$CALIPER" && -f "$NETWORK" && -f "$CHECK" ]] || { echo "Missing existing Caliper or hierauth configuration."; exit 1; }
cd "$WS"
mkdir -p logs
exec 9>"$WS/logs/hierauth-Cplus.lock"
flock -n 9 || { echo "Another C+ campaign is running."; exit 1; }
OUT="$(mktemp -d "$WS/logs/hierauth-scale-Cplus-$(date +%Y%m%d_%H%M%S)-XXXXXX")"
mkdir -p "$OUT"/{traces,probes,peer-logs}
exec > >(tee -a "$OUT/campaign.log") 2>&1
echo "Output directory: $OUT"
echo "Started: $(date -Is)"
echo "CPUs: $(nproc)"
free -h
uptime
df -h "$WS"
node --version
"$CALIPER" --version
cp "$NETWORK" "$OUT/network-config.snapshot.yaml"
cp "$0" "$OUT/runner.snapshot.sh"
# Validate every required authorization field, not just RPC status.
cat > "$OUT/validate_probe.py" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
expected={"allowed":True,"reason":"OK","phase":"combined","scenario":sys.argv[2],
          "nearestCommonParent":"ROOT","sourceDepth":4,"targetDepth":1,"stateReads":11}
for k,v in expected.items():
    if d.get(k)!=v: raise SystemExit(f"PROBE FAIL: {k}: {d.get(k)!r} != {v!r}")
PY
core_health() {
    local c state
    for c in "${CORE[@]}"; do
        state="$(timeout 10s docker inspect --format '{{.State.Running}}' "$c")" || return 1
        [[ "$state" == true ]] || { echo "Core container not running: $c"; return 1; }
    done
}
probe() {
    local label="$1" start end rc=0
    start="$(date +%s%3N)"
    core_health &&
        timeout --kill-after=5s 15s bash "$CHECK" "$SCENARIO" 4 \
            > "$OUT/probes/$label.json" 2>"$OUT/probes/$label.stderr" &&
        python3 "$OUT/validate_probe.py" "$OUT/probes/$label.json" "$SCENARIO" || rc=$?
    end="$(date +%s%3N)"
    printf '%s\t%s\t%s\t%s\n' "$(date -Is)" "$label" "$((end-start))" "$rc" >> "$OUT/probe-status.tsv"
    if ((rc!=0)); then echo "Probe failed: $label (rc=$rc)"; return 1; fi
    echo "Probe passed: $label"
}
recover() {
    local label="$1" streak=0 i
    for i in 1 2 3 4 5 6; do
        if probe "$label-$i"; then
            streak=$((streak+1))
        else
            streak=0
        fi
        if ((streak>=3)); then return 0; fi
        sleep 3
    done
    return 1
}
printf 'timestamp\tprobe\telapsed_ms\texit_code\n' > "$OUT/probe-status.tsv"
if ! core_health; then
    echo "PREFLIGHT=FAIL: start existing Fabric core containers before running C+."
    exit 1
fi
if ! recover preflight; then
    echo "PREFLIGHT=FAIL: existing authorization scenario did not recover."
    echo "See $OUT/probes and probe-status.tsv."
    exit 1
fi
echo "PREFLIGHT=PASS"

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


# Same warm-up and measurement durations as C. Each rate/repeat is isolated.
python3 - "$OUT" "$SCENARIO" "$COOLDOWN" <<'PY'
import csv,json,sys
from pathlib import Path
out=Path(sys.argv[1]); sid=sys.argv[2]
manifest=[]
for rate in (20,30,40,50,60,70,80):
    for r in (1,2,3):
        w=4
        run=f"r{r}-w{w}-t{rate}"
        cfg={"test":{"name":f"hierauth-Cplus-{run}",
             "description":"Read-only logical-domain authorization load test",
             "workers":{"number":w},"rounds":[]}}
        for phase,seconds in [("warmup",8),("measured",40)]:
            label=f"{run}-{phase}"; count=rate*seconds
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
(out/"protocol.json").write_text(json.dumps({
    "workers":4,"rates_tps":[20,30,40,50,60,70,80],"repeats":3,
    "warmup_seconds_nominal":8,"measurement_seconds_nominal":40,
    "order":"ascending load, then repeat", "cooldown_seconds":int(sys.argv[3]),
    "manager_timeout_seconds":300, "stop_verified_pct_below":95,
    "stop_on_any_non_rpc_validation_failure":True,
    "recovery":"3 consecutive successful CLI probes, up to 6 attempts",
    "note":"Safety threshold is not a scientific definition of stable capacity."
},indent=2)+'\n')
print("CONFIG_VALIDATION=PASS")
print("Planned measured rounds:",sum(m["phase"]=="measured" for m in manifest))
print("Planned measured queries:",sum(m["expected"] for m in manifest if m["phase"]=="measured"))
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
    started_run=(out/f"caliper-{run}.log").exists()
    for p in files:
        try: rows.extend(read(p))
        except Exception as e: problems.append(f'trace read error {p.name}: {e}')
    counts=Counter(); seen=set(); times=[]; all_times=[]; starts=[]; ends=[]; verified=0; rpc_fail=0; decision_fail=0; other_fail=0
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
            elif row['verified']=='false':
                if row['rpc_status'].lower()=='failed' or row['error'].startswith('RPC status '):
                    rpc_fail+=1
                elif row['error'].startswith('Unexpected authorization decision:'):
                    decision_fail+=1
                else:
                    other_fail+=1
            else: problems.append('invalid verified flag')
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
    start_span=(max(starts)-min(starts))/1000 if starts else 0
    rec=dict(m,recorded=len(rows),verified=verified,unverified=len(rows)-verified,
             verified_pct=fnum(100*verified/len(rows)) if rows else None,
             verified_of_planned_pct=fnum(100*verified/n),
             rpc_fail=rpc_fail,decision_fail=decision_fail,other_fail=other_fail,
             first_start_ms=min(starts) if starts else None,last_finish_ms=max(ends) if ends else None,
             completion_span_s=fnum(span),
             trace_start_rate_tps=fnum((len(starts)-1)/start_span) if start_span>0 else None,
             caliper_success=report[0] if report else None,caliper_fail=report[1] if report else None,
             send_tps=report[2] if report else None,throughput_tps=report[3] if report else None,
             verified_goodput_tps=fnum(verified/span) if span>0 else None,
             mean_verified_ms=fnum(statistics.mean(times)) if times else None,
             p95_verified_ms=fnum(p95(times)) if times else None,
             max_verified_ms=fnum(max(times)) if times else None,
             mean_all_attempt_ms=fnum(statistics.mean(all_times)) if all_times else None,
             p95_all_attempt_ms=fnum(p95(all_times)) if all_times else None,
             trace_validation='NOT_RUN' if not started_run else ('PASS' if not problems else 'FAIL'),
             validation_notes='; '.join(dict.fromkeys(problems)))
    rounds.append(rec)
    if m['phase']=='measured' and started_run and not problems:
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
             rpc_fail=sum(x['rpc_fail'] for x in rs),
             decision_fail=sum(x['decision_fail'] for x in rs),
             other_fail=sum(x['other_fail'] for x in rs),
             caliper_success=sum(x['caliper_success'] for x in rs),
             caliper_fail=sum(x['caliper_fail'] for x in rs),
             mean_send_tps=fnum(statistics.mean(x['send_tps'] for x in rs)),
             mean_throughput_tps=fnum(statistics.mean(x['throughput_tps'] for x in rs)),
             mean_verified_goodput_tps=fnum(statistics.mean(x['verified_goodput_tps'] for x in rs)) if all(x['verified_goodput_tps'] is not None for x in rs) else None,
             min_verified_goodput_tps=fnum(min(x['verified_goodput_tps'] for x in rs)) if all(x['verified_goodput_tps'] is not None for x in rs) else None,
             max_verified_goodput_tps=fnum(max(x['verified_goodput_tps'] for x in rs)) if all(x['verified_goodput_tps'] is not None for x in rs) else None,
             repeat_goodput_sd_tps=fnum(statistics.stdev(x['verified_goodput_tps'] for x in rs)) if len(rs)>1 and all(x['verified_goodput_tps'] is not None for x in rs) else None,
             pooled_mean_verified_ms=fnum(statistics.mean(t)) if t else None,
             pooled_p95_verified_ms=fnum(p95(t)) if t else None,
             pooled_max_verified_ms=fnum(max(t)) if t else None,
             repeat_mean_sd_ms=fnum(statistics.stdev(means)) if len(means)>1 else None,
             pooled_mean_all_attempt_ms=fnum(statistics.mean(a)) if a else None,
             pooled_p95_all_attempt_ms=fnum(p95(a)) if a else None)
    groups.append(rec)
keys=list(groups[0]) if groups else ['workers','target_tps','valid_repeats']
# Write every planned rate, including untested rates, to avoid implying success.
if groups:
    template=keys
else:
    template=['workers','target_tps','valid_repeats','recorded','verified','unverified','verified_pct','rpc_fail','decision_fail','other_fail','caliper_success','caliper_fail','mean_send_tps','mean_throughput_tps','mean_verified_goodput_tps','min_verified_goodput_tps','max_verified_goodput_tps','repeat_goodput_sd_tps','pooled_mean_verified_ms','pooled_p95_verified_ms','pooled_max_verified_ms','repeat_mean_sd_ms','pooled_mean_all_attempt_ms','pooled_p95_all_attempt_ms']
keys=template+['planned_repeats','group_status']
existing={int(x['target_tps']):x for x in groups}
groups=[]
for rate in sorted({int(m['target_tps']) for m in manifest}):
    x=existing.get(rate,dict(workers=4,target_tps=rate,valid_repeats=0))
    relevant=[m for m in rounds if int(m['target_tps'])==rate and m['phase']=='measured']
    x['planned_repeats']=len(relevant)
    x['group_status']='COMPLETE' if x['valid_repeats']==len(relevant) else ('NOT_RUN' if all(m['trace_validation']=='NOT_RUN' for m in relevant) else 'PARTIAL')
    groups.append(x)
write(out/'by_load.csv',groups,keys)
print('\n===== Final concurrency/load summary (measured rounds only) =====')
for x in groups:
    if not x['valid_repeats']:
        print(f"W=4 target={x['target_tps']} TPS: {x['group_status']}; no validated measurement")
        continue
    print(f"W={x['workers']} target={x['target_tps']} TPS: repeats={x['valid_repeats']}/3, "
          f"verified={x['verified']}/{x['recorded']}, mean={x['pooled_mean_verified_ms']} ms, "
          f"P95={x['pooled_p95_verified_ms']} ms, send={x['mean_send_tps']} TPS, "
          f"throughput={x['mean_throughput_tps']} TPS, verified goodput={x['mean_verified_goodput_tps']} TPS")
ok=all(x['trace_validation']=='PASS' for x in rounds) and len(groups)==7 and all(x['valid_repeats']==x['planned_repeats'] for x in groups)
auth=all(x['recorded']==x['verified'] and x['recorded']>0 for x in rounds)
print('CAMPAIGN_VALIDATION='+('PASS' if ok else 'FAIL'))
print('ALL_AUTHORIZED='+('YES' if auth else 'NO'))
print('Final output:',out)
print('Measured results:',out/'by_load.csv')
print('All rounds:',out/'per_round.csv')
sys.exit(0 if ok and auth else 2)
PY


# Stop escalation based on the recorded data; distinguish RPC and decision failures.
cat > "$OUT/gate.py" <<'PY'
import csv,sys
from pathlib import Path
out=Path(sys.argv[1]); run=sys.argv[2]
with (out/'per_round.csv').open() as f:
    rows=[r for r in csv.DictReader(f) if r['run']==run]
if len(rows)!=2: raise SystemExit("STOP: missing round metadata")
for r in rows:
    if r['trace_validation']!='PASS':
        raise SystemExit("STOP: incomplete or invalid trace: "+r['label'])
    if int(r['decision_fail']) or int(r['other_fail']):
        raise SystemExit("STOP: non-RPC verification failure: "+r['label'])
    if 100*int(r['verified']) < 95*int(r['expected']):
        raise SystemExit("STOP: verified fraction below 95%: "+r['label'])
print("ROUND_GATE=PASS")
PY

# Monitor the same VM throughout the campaign, with timestamped samples.
# vmstat's first row is a since-boot average, not a 1-second interval.
vmstat -t 1 > "$OUT/vmstat.txt" &
VM_PID=$!
(
    trap 'exit 0' TERM INT
    while :; do
        ts="$(date -Is)"
        if timeout --kill-after=2s 10s docker stats --no-stream --format '{{json .}}' > "$OUT/.docker-sample.tmp" 2>>"$OUT/docker-stats-errors.log"; then
            while IFS= read -r line; do
                printf '%s\t%s\n' "$ts" "$line"
            done < "$OUT/.docker-sample.tmp"
        else
            printf '%s\tERROR: docker stats failed or timed out\n' "$ts" >&2
        fi
        sleep 5
    done
) > "$OUT/docker-stats.tsv" 2>>"$OUT/docker-stats-errors.log" &
DOCKER_PID=$!
printf 'timestamp\trun\tevent\tdetail\n' > "$OUT/events.tsv"
event() { printf '%s\t%s\t%s\t%s\n' "$(date -Is)" "$1" "$2" "${3:-}" >> "$OUT/events.tsv"; }
record_states() {
    local label="$1" c
    for c in "${CORE[@]}"; do
        timeout 10s docker inspect --format '{{.Name}} {{json .State}}' "$c" || true
    done > "$OUT/peer-logs/$label-states.txt" 2>&1
}
capture_logs() {
    local run="$1" since="$2" c
    for c in "${CORE[@]}"; do
        timeout --kill-after=2s 20s docker logs --timestamps --since "$since" "$c" \
            > "$OUT/peer-logs/$run-$c.log" 2>&1 || true
    done
    # Save logs for all existing hierauth chaincode containers, including exited ones.
    while IFS= read -r c; do
        [[ -n "$c" ]] || continue
        timeout --kill-after=2s 20s docker logs --timestamps --since "$since" "$c" \
            > "$OUT/peer-logs/$run-$c.log" 2>&1 || true
    done < <(timeout 10s docker ps -a --format '{{.Names}}' | grep -E '^dev-peer.*-hierauth_' || true)
    record_states "$run-after"
}
stop_monitors() {
    kill "$VM_PID" "$DOCKER_PID" 2>/dev/null || true
    wait "$VM_PID" "$DOCKER_PID" 2>/dev/null || true
    rm -f "$OUT/.docker-sample.tmp"
}
finish() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    stop_monitors
    python3 "$OUT/summarize.py" "$OUT"
    local summary_rc=$?
    echo "Summary exit code: $summary_rc (2 means incomplete and/or unverified)"
    record_states final
    if [[ ! -f "$OUT/stop-reason.txt" ]]; then
        printf 'Campaign interrupted or aborted; runner exit=%s\n' "$rc" > "$OUT/stop-reason.txt"
    fi
    echo "Stop status: $(cat "$OUT/stop-reason.txt")"
    echo "Final output: $OUT"
    # Archive without network credentials/config snapshot (kept locally).
    ARCHIVE="$HOME/$(basename "$OUT")-results.tar.gz"
    tar --exclude="$(basename "$OUT")/network-config.snapshot.yaml" \
        -czf "$ARCHIVE" -C "$(dirname "$OUT")" "$(basename "$OUT")"
    local tar_rc=$?
    if ((tar_rc==0)); then echo "RESULT_ARCHIVE=$ARCHIVE"; else echo "ARCHIVE_FAILED: use $OUT"; fi
    if ((rc==0 && (summary_rc!=0 || tar_rc!=0))); then rc=2; fi
    exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
record_states initial
mapfile -t RUNS < <(python3 - "$OUT/manifest.csv" <<'PY'
import csv,sys
with open(sys.argv[1]) as f:
    print('\n'.join(dict.fromkeys(row['run'] for row in csv.DictReader(f))))
PY
)
for run in "${RUNS[@]}"; do
    echo "===== $run ====="
    if ! core_health; then
        echo "Core container stopped before $run" > "$OUT/stop-reason.txt"
        exit 2
    fi
    since="$(date -Is)"
    event "$run" start
    set +e
    timeout --signal=TERM --kill-after=30s 300s "$CALIPER" launch manager \
       --caliper-workspace "$WS" \
       --caliper-networkconfig "$NETWORK" \
       --caliper-benchconfig "$OUT/benchmark-$run.yaml" \
       --caliper-flow-only-test \
       --caliper-report-path "$OUT/report-$run.html" \
       2>&1 | tee "$OUT/caliper-$run.log"
    rc=${PIPESTATUS[0]}
    set -e
    event "$run" manager_end "exit=$rc"
    capture_logs "$run" "$since"
    # The summarizer deliberately returns 2 until all planned runs are complete.
    set +e
    python3 "$OUT/summarize.py" "$OUT" > "$OUT/summary-latest.log" 2>&1
    sr=$?
    set -e
    if [[ "$rc" != 0 || "$sr" != 0 && "$sr" != 2 || ! -s "$OUT/report-$run.html" ]]; then
        echo "Manager failure, timeout, report missing or summary error: $run (manager=$rc, summary=$sr)" > "$OUT/stop-reason.txt"
        exit 2
    fi
    if ! python3 "$OUT/gate.py" "$OUT" "$run" 2>&1 | tee "$OUT/gate-$run.log"; then
        # Gate diagnostics are also emitted on stderr by Python; preserve the raw traces.
        echo "Safety gate failed at $run; inspect per_round.csv and campaign.log" > "$OUT/stop-reason.txt"
        event "$run" safety_stop
        exit 2
    fi
    event "$run" cooldown_start
    sleep "$COOLDOWN"
    if ! recover "post-$run"; then
        echo "Recovery probes failed after $run" > "$OUT/stop-reason.txt"
        event "$run" recovery_failed
        exit 2
    fi
    event "$run" recovery_pass
done
echo "All planned load/repeat pairs executed" > "$OUT/stop-reason.txt"
echo "CPLUS_RUNS_COMPLETE=YES"
