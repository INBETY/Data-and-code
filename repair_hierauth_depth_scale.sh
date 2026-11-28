#!/usr/bin/env bash
# Repair only the failing JSON parser in a COPY of experiment B.
set -euo pipefail

W="$HOME/caliper-workspace"
OLD="$W/logs/hierauth-scale-B-20261126_103708-JwjXf1"
SOURCE="$HOME/下载/run_hierauth_depth_scale.sh"
if [[ ! -f "$SOURCE" ]]; then
  SOURCE="$(dirname "$(realpath "$0")")/run_hierauth_depth_scale.sh"
fi
[[ -f "$SOURCE" && -f "$OLD/workload.js" ]] || {
  echo "Missing original script or failed workload.js; no changes made."
  exit 1
}
FIXED="$(dirname "$SOURCE")/run_hierauth_depth_scale_fixed_$(date +%Y%m%d_%H%M%S).sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

python3 - "$SOURCE" "$OLD/workload.js" "$TMP" <<'PY'
import sys
from pathlib import Path

source, workload, tmp = map(Path, sys.argv[1:])
js = workload.read_text()
lines = js.splitlines()
if len(lines) < 41 or lines[40].count("JSON.parse(") != 1:
    print("Unexpected line 41. No changes made.")
    print("\n".join(f"{i+1}: {lines[i]}" for i in range(34, min(46, len(lines)))))
    raise SystemExit(1)

old = lines[40]
original = source.read_text()
if original.count(old) != 1:
    print("Cannot uniquely match the failed line to the original script.")
    print("Failed line:", old)
    raise SystemExit(1)

# A Uint8Array's default .toString() may produce "123,34,...".
# Decode real byte arrays or a string containing the exact decimal-byte sequence.
# Never synthesize a response, swallow a parsing error, or change validation.
decoder = r"""((raw) => { const v = ArrayBuffer.isView(raw) ? Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength).toString('utf8') : raw; if (typeof v === 'string' && /^(?:[0-9]{1,3},)+[0-9]{1,3}$/.test(v)) { const bytes = v.split(',').map(Number); if (bytes.every(b => b >= 0 && b <= 255)) return JSON.parse(Buffer.from(bytes).toString('utf8')); } return JSON.parse(v); })"""
new = old.replace("JSON.parse(", decoder + "(", 1)

(tmp / "fixed.sh").write_text(original.replace(old, new, 1))
(tmp / "workload.js").write_text(js.replace(old, new, 1))
(tmp / "test.js").write_text(
    "const assert = require('node:assert/strict');\n"
    "const decode = " + decoder + ";\n"
    "const expected = {allowed:true, reason:'OK', sourceDepth:2, stateReads:9};\n"
    "const text = JSON.stringify(expected);\n"
    "const bytes = Uint8Array.from(Buffer.from(text));\n"
    "for (const raw of [text, Buffer.from(text), bytes, bytes.toString()]) "
    "assert.deepEqual(decode(raw),expected);\n"
    "for (const raw of ['123,999,125','not JSON','123,34']) "
    "assert.throws(()=>decode(raw));\n"
    "assert.equal(decode('{\"allowed\":false}').allowed,false);\n"
    "console.log('JSON_DECODER_SELF_TEST=PASS');\n"
)
print("Original failing line:", old)
print("Patched the unique matching line in the script copy.")
PY

bash -n "$TMP/fixed.sh"
node --check "$TMP/workload.js"
node "$TMP/test.js"
[[ ! -e "$FIXED" ]] || { echo "Output already exists; stop."; exit 1; }
cp "$TMP/fixed.sh" "$FIXED"
echo "Original script preserved: $SOURCE"
echo "Failed run preserved: $OLD"
echo "Fixed copy: $FIXED"
echo "PATCH_VALIDATION=PASS"
echo "Starting the original experiment design with the repaired decoder."
bash "$FIXED"
