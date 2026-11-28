#!/usr/bin/env bash
# Experiment B: N=32; source hierarchy depths 2,4,6; state-only read benchmark.
# Creates new namespaced ledger states. Does not redeploy or reset Fabric.
set -euo pipefail
export LC_ALL=C
W="$HOME/caliper-workspace"
H="$HOME/hierauth-experiment"
CLI="$W/node_modules/.bin/caliper"
NET="$W/networks/hierauthNetwork.yaml"
for f in "$CLI" "$NET" "$H/scripts/prepare-scenario.sh" "$H/scripts/check-scenario.sh"; do
    [[ -f "$f" ]] || { echo "Required file missing: $f" >&2; exit 1; }
done
command -v python3 >/dev/null
command -v node >/dev/null
command -v vmstat >/dev/null
cd "$W"
mkdir -p logs
OUT=$(mktemp -d "$W/logs/hierauth-scale-B-$(date +%Y%m%d_%H%M%S)-XXXXXX")
export OUT W
mkdir "$OUT/traces"
echo "Output directory: $OUT"
exec > >(tee "$OUT/campaign.log") 2>&1
date -Is
echo "CPUs: $(nproc)"
free -h
uptime
node --version
"$CLI" --version
vmstat 1 > "$OUT/vmstat.txt" &
MON=$!
trap 'kill "$MON" 2>/dev/null || true; wait "$MON" 2>/dev/null || true' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Fresh scenario IDs, fixed N, fixed users per domain; do not reuse A's ledger keys.
TAG="$(date +%m%d%H%M%S)${OUT##*-}"
TAG="${TAG//[^a-zA-Z0-9]/}"
printf 'depth,scenario,domains,users,expected_reads\n' > "$OUT/manifest.csv"
for D in 2 4 6; do
    SID="n32d${D}b${TAG}"
    echo "===== Initialize N=32 depth=$D scenario=$SID ====="
    bash "$H/scripts/prepare-scenario.sh" "$SID" 32 "$D" 2 | tee "$OUT/seed-d${D}.log"
    bash "$H/scripts/check-scenario.sh" "$SID" "$D" | tee "$OUT/preflight-d${D}.json"
    python3 - "$OUT" "$SID" "$D" <<'PY_SEED'
import csv,json,sys
from pathlib import Path
out,sid,d=Path(sys.argv[1]),sys.argv[2],int(sys.argv[3])
def objects(path):
    for line in path.read_text().splitlines():
        try:
            obj=json.loads(line)
            if isinstance(obj,dict): yield obj
        except ValueError: pass
meta=next((x for x in objects(out/f'seed-d{d}.log') if x.get('id')==sid and 'domainCount' in x),None)
dec=next((x for x in objects(out/f'preflight-d{d}.json') if 'allowed' in x),None)
assert meta and meta['domainCount']==32 and meta['maxDepth']==d and meta['usersPerDomain']==2, 'Unexpected scenario metadata'
assert len(meta['domainIds'])==32 and sum(map(len,meta['usersByDomain'].values()))==64, 'Unexpected seeded topology'
assert meta['sourceDomain']==f'SRC{d}' and meta['targetDomain']=='TARGET' and meta['referenceParent']=='ROOT'
assert dec and dec.get('allowed') is True and dec.get('reason')=='OK' and dec.get('scenario')==sid
assert dec.get('phase')=='combined' and dec.get('nearestCommonParent')=='ROOT'
assert dec.get('sourceDepth')==d and dec.get('targetDepth')==1
reads=dec.get('stateReads')
assert type(reads) is int and reads>0
if d==4: assert reads==11, 'Depth-4 reference differs from Experiment A'
with (out/'manifest.csv').open('a',newline='') as f: csv.writer(f).writerow([d,sid,32,64,reads])
print(f'PREFLIGHT PASS: depth={d} reads={reads}')
PY_SEED
done

# Same request, timing boundary and synchronous per-request trace as the A diagnosis.
cat > "$OUT/workload.js" <<'JS'
'use strict';
const fs = require('fs');
const path = require('path');
const {WorkloadModuleBase} = require('@hyperledger/caliper-core');
class DepthWorkload extends WorkloadModuleBase {
    async initializeWorkloadModule(...args) {
        await super.initializeWorkloadModule(...args);
        const a = this.roundArguments;
        this.seq = 0;
        this.file = path.join(a.traceDir, `${a.label}-worker${this.workerIndex}-pid${process.pid}-${Date.now()}.csv`);
        fs.writeFileSync(this.file, 'label,scenario,depth,worker,sequence,startedEpochMs,clientElapsedMs,allowed,reason,nearestCommonParent,sourceDepth,targetDepth,stateReads,valid,error\n', {flag:'wx'});
        console.log('[TRACE_INIT] ' + this.file);
    }
    async submitTransaction() {
        const a = this.roundArguments;
        const seq = ++this.seq;
        const started = Date.now(), t0 = process.hrtime.bigint();
        let status, result, decision = {}, elapsed, valid = false, err = '';
        try {
            result = await this.sutAdapter.sendRequests({
                contractId: 'hierauth', contractFunction: 'EvaluateAuthorizationState', readOnly:true,
                contractArguments: [a.scenarioId, `U_SRC${a.depth}_0`, 'TARGET', 'CS_TARGET', 'DATA_TARGET', 'ROOT', '["A","B"]', '0', '4102444800']
            });
            elapsed = Number(process.hrtime.bigint()-t0)/1e6;
            status = Array.isArray(result) ? result[0] : result;
            if (!status || typeof status.GetResult !== 'function') throw new Error('No Caliper TxStatus result');
            const raw = status.GetResult();
            decision = JSON.parse(Buffer.isBuffer(raw) ? raw.toString('utf8') : String(raw));
            valid = decision.allowed === true && decision.reason === 'OK' &&
                decision.phase === 'combined' && decision.scenario === a.scenarioId &&
                decision.nearestCommonParent === 'ROOT' && decision.sourceDepth === a.depth &&
                decision.targetDepth === 1 && decision.stateReads === a.expectedReads;
            if (!valid) throw new Error('Unexpected authorization response');
        } catch(e) {
            if (elapsed === undefined) elapsed = Number(process.hrtime.bigint()-t0)/1e6;
            err = String(e.message || e); valid = false;
        } finally {
            const csv = x => '"' + String(x ?? '').replace(/"/g,'""').replace(/[\r\n]+/g,' ') + '"';
            fs.appendFileSync(this.file,[a.label,a.scenarioId,a.depth,this.workerIndex,seq,started,elapsed.toFixed(3),decision.allowed,decision.reason,decision.nearestCommonParent,decision.sourceDepth,decision.targetDepth,decision.stateReads,valid,err].map(csv).join(',')+'\n');
        }
        if (!valid) throw new Error(err);
        return result;
    }
    async cleanupWorkloadModule() {
        console.log(`[TRACE_CLEANUP] ${this.file} submitted=${this.seq}`);
        await super.cleanupWorkloadModule();
    }
}
module.exports.createWorkloadModule = () => new DepthWorkload();
JS
node --check "$OUT/workload.js"
# JSON is a YAML-compatible benchmark configuration; no extra packages needed.
python3 - "$OUT" "$W" <<'PY_CONFIG'
import csv,json,sys
from pathlib import Path
out,w=map(Path,sys.argv[1:])
meta={int(x['depth']):x for x in csv.DictReader((out/'manifest.csv').open())}
assert set(meta)=={2,4,6}
for rep,order in enumerate([(2,4,6),(4,6,2),(6,2,4)],1):
    rounds=[]
    for d in order:
        for phase,count,tps in [('warmup',10,1),('measured',200,5)]:
            label=f'r{rep}-d{d}-{phase}'
            rounds.append({'label':label,'txNumber':count,'rateControl':{'type':'fixed-rate','opts':{'tps':tps}},
                'workload':{'module':str((out/'workload.js').relative_to(w)),
                'arguments':{'label':label,'scenarioId':meta[d]['scenario'],'depth':d,
                'expectedReads':int(meta[d]['expected_reads']),'traceDir':str(out/'traces')}}})
    config={'test':{'name':f'hierauth-depth-B-r{rep}','description':'State-only logical hierarchy depth benchmark','workers':{'number':1},'rounds':rounds}}
    (out/f'benchmark-r{rep}.yaml').write_text(json.dumps(config,indent=2)+'\n')
PY_CONFIG

# Validate traces and Caliper tables together. The independent client's P95 is nearest-rank.
cat > "$OUT/summarize.py" <<'PY_SUM'
import csv,json,math,re,statistics,sys
from pathlib import Path
out=Path(sys.argv[1]); upto=int(sys.argv[2])
meta={int(x['depth']):x for x in csv.DictReader((out/'manifest.csv').open())}
rows=[]; pooled={d:[] for d in meta}
def metrics(xs):
    xs=sorted(xs)
    return dict(min_ms=round(xs[0],3),mean_ms=round(statistics.mean(xs),3),
        median_ms=round(statistics.median(xs),3),p95_ms=round(xs[math.ceil(.95*len(xs))-1],3),max_ms=round(xs[-1],3))
def write(name,data):
    if not data: return
    with (out/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(data[0]));w.writeheader();w.writerows(data)
for rep in range(1,upto+1):
    log=(out/f'caliper-r{rep}.log').read_text()
    tables={}
    for line in log.splitlines():
        if line.lstrip().startswith('|'):
            fields=[v.strip() for v in line.strip().strip('|').split('|')]
            if len(fields)==8 and re.fullmatch(r'r[123]-d[246]-(?:warmup|measured)',fields[0]):
                tables[fields[0]]=fields
    for d in (2,4,6):
        for phase,n in [('warmup',10),('measured',200)]:
            label=f'r{rep}-d{d}-{phase}'
            files=list((out/'traces').glob(label+'-worker*.csv'))
            assert len(files)==1, f'{label}: expected one trace, found {len(files)}'
            with files[0].open(newline='') as f: rec=list(csv.DictReader(f))
            assert len(rec)==n, f'{label}: trace count {len(rec)} != {n}'
            assert sorted(int(x['sequence']) for x in rec)==list(range(1,n+1)),f'{label}: duplicate/missing sequence'
            expected=meta[d]
            for x in rec:
                assert x['label']==label and x['scenario']==expected['scenario'] and int(x['depth'])==d
                assert x['allowed']=='true' and x['valid']=='true' and x['reason']=='OK' and not x['error'], f'{label}: invalid authorization'
                assert x['nearestCommonParent']=='ROOT' and int(x['sourceDepth'])==d and int(x['targetDepth'])==1
                assert int(x['stateReads'])==int(expected['expected_reads'])
            values=[float(x['clientElapsedMs']) for x in rec]
            assert all(math.isfinite(x) and x>=0 for x in values)
            t=tables.get(label)
            assert t and int(t[1])==n and int(t[2])==0,f'{label}: missing or invalid Caliper table'
            row=dict(repeat=rep,depth=d,domains=32,phase=phase,verified_queries=n,failures=0,
                **metrics(values),send_rate_tps=float(t[3]),throughput_tps=float(t[7]),state_reads=int(expected['expected_reads']))
            rows.append(row)
            if phase=='measured': pooled[d].extend(values)
            print(f"{label}: recorded={n}/{n} authorized={n} mean_ms={row['mean_ms']} p95_ms={row['p95_ms']} reads={row['state_reads']} validation=PASS")
write('per_round.csv',rows)
summary=[]
for d,values in sorted(pooled.items()):
    rs=[r for r in rows if r['depth']==d and r['phase']=='measured']
    assert len(values)==200*upto and len(rs)==upto
    summary.append(dict(depth=d,domains=32,users=64,repeats=upto,verified_queries=len(values),
        failures=0,**metrics(values),throughput_tps=round(statistics.mean(r['throughput_tps'] for r in rs),3),
        repeat_mean_sd_ms=round(statistics.stdev(r['mean_ms'] for r in rs),3) if upto>1 else '',
        state_reads=int(meta[d]['expected_reads'])))
write('by_depth.csv',summary)
if upto==3:
    print('\n===== Final hierarchy-depth summary (measured rounds only) =====')
    for r in summary:
        print(f"H={r['depth']}: {r['verified_queries']} verified queries, mean={r['mean_ms']} ms, P95={r['p95_ms']} ms, throughput={r['throughput_tps']} TPS, stateReads={r['state_reads']}")
PY_SUM
python3 -m py_compile "$OUT/summarize.py"
for R in 1 2 3; do
    echo "===== Repeat $R of 3 ====="
    "$CLI" launch manager \
        --caliper-workspace "$W" \
        --caliper-networkconfig "$NET" \
        --caliper-benchconfig "$OUT/benchmark-r${R}.yaml" \
        --caliper-flow-only-test \
        --caliper-report-path "$OUT/report-r${R}.html" \
        2>&1 | tee "$OUT/caliper-r${R}.log"
    [[ -s "$OUT/report-r${R}.html" ]] || { echo "Missing report; stop." >&2; exit 1; }
    python3 "$OUT/summarize.py" "$OUT" "$R"
done
kill "$MON" 2>/dev/null || true
wait "$MON" 2>/dev/null || true
python3 - "$OUT/vmstat.txt" <<'PY_VM'
import sys
samples=[]
for l in open(sys.argv[1]):
    try:
        f=list(map(int,l.split()))
    except ValueError: continue
    if len(f)>=17: samples.append(f)
samples=samples[1:] # First vmstat observation is averaged since boot.
if samples:
    print(f'VM samples={len(samples)} active_swap_samples={sum(x[6]!=0 or x[7]!=0 for x in samples)} max_iowait_pct={max(x[15] for x in samples)} idle_below_10pct_samples={sum(x[14]<10 for x in samples)}')
else: print('WARNING: no usable vmstat samples')
PY_VM
echo 'CAMPAIGN_VALIDATION=PASS'
echo "Final output: $OUT"
echo "Measured results: $OUT/by_depth.csv"
echo "All rounds: $OUT/per_round.csv"
