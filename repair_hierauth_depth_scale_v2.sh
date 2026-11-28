#!/usr/bin/env bash
# Experiment B repair v2: locate the actual JSON parser rather than a stack line.
set -euo pipefail

W="$HOME/caliper-workspace"
FAILED="${1:-$W/logs/hierauth-scale-B-20261126_103708-JwjXf1}"
SOURCE="$HOME/下载/run_hierauth_depth_scale.sh"
if [[ ! -f "$SOURCE" ]]; then
    SOURCE="$(dirname "$(realpath "$0")")/run_hierauth_depth_scale.sh"
fi
for f in "$SOURCE" "$FAILED/workload.js"; do
    if [[ ! -f "$f" ]]; then
        echo "Missing: $f"
        echo "No original files modified."
        exit 1
    fi
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

python3 - "$SOURCE" "$FAILED/workload.js" "$TMP" <<'PY'
import re, sys
from pathlib import Path

source, workload, tmp = map(Path, sys.argv[1:])
js = workload.read_text(encoding="utf-8")
original = source.read_text(encoding="utf-8")
pattern = re.compile(r"\bJSON\s*\.\s*parse\s*\(")

# Inspect the generated workload, not the rethrow location in the stack.
matches = [(i, line) for i, line in enumerate(js.splitlines(), 1)
           if pattern.search(line)]
if len(matches) != 1 or len(list(pattern.finditer(js))) != 1:
    print("Cannot uniquely locate a JSON.parse call. No changes made.")
    for i, line in matches:
        print(f"{i}: {line}")
    raise SystemExit(1)

number, old = matches[0]
print(f"Actual JSON parser at workload.js:{number}")
print("BEFORE:", old.strip())

if original.count(old) != 1:
    print("Cannot uniquely match this line in the original shell script.")
    print("No changes made.")
    raise SystemExit(1)

# Preserve ordinary JSON parsing, including its optional reviver.
# Normalize binary views or a decimal-byte string produced by Uint8Array.toString().
decoder = r"""((raw, reviver) => { let v = ArrayBuffer.isView(raw) ? Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength).toString('utf8') : raw; if (typeof v === 'string' && /^(?:[0-9]{1,3},)+[0-9]{1,3}$/.test(v.trim())) { const b = v.trim().split(',').map(Number); if (b.every(x => x >= 0 && x <= 255)) v = Buffer.from(b).toString('utf8'); } return JSON.parse(v, reviver); })"""
new = pattern.sub(lambda _: decoder + "(", old, count=1)
print("AFTER: ", new.strip())

(tmp / "fixed.sh").write_text(original.replace(old, new, 1), encoding="utf-8")
(tmp / "workload.js").write_text(js.replace(old, new, 1), encoding="utf-8")

tests = r"""
const assert = require('node:assert/strict');
const expected = {allowed:true,reason:'OK',nearestCommonParent:'ROOT',
    sourceDepth:2,targetDepth:1,stateReads:9,note:'授权'};
const s = JSON.stringify(expected);
const b = Buffer.from(s,'utf8');
const u = Uint8Array.from(b);
for (const v of [s,b,u,u.toString()]) assert.deepEqual(decode(v),expected);
// Respect a view's actual byte offset and length.
const padded = Uint8Array.from([88,...u,88]);
assert.deepEqual(decode(padded.subarray(1,padded.length-1)),expected);
// Also test the common problematic expression used in older workloads.
for (const v of [s,b,u]) {
    const oldArgument = Buffer.isBuffer(v) ? v.toString('utf8') : String(v);
    assert.deepEqual(decode(oldArgument),expected);
}
for (const v of ['123,999,125','not JSON','123,34']) assert.throws(()=>decode(v));
assert.equal(decode('{"allowed":false}').allowed,false);
assert.deepEqual(decode('{"x":1}', (k,v)=>k==='x'?2:v), {x:2});
console.log('JSON_DECODER_SELF_TEST=PASS');
"""
(tmp / "test.js").write_text("const decode = " + decoder + ";\n" + tests, encoding="utf-8")
PY

bash -n "$TMP/fixed.sh"
node --check "$TMP/workload.js"
node "$TMP/test.js"

FIXED="$(mktemp "$(dirname "$SOURCE")/run_hierauth_depth_scale_fixed_v2_XXXXXXXX.sh")"
cp "$TMP/fixed.sh" "$FIXED"
echo "Original script preserved: $SOURCE"
echo "Failed-run logs preserved: $FAILED"
echo "Fixed script: $FIXED"
echo "PATCH_VALIDATION=PASS"
echo "Starting experiment B with the unchanged benchmark design."
bash "$FIXED"
