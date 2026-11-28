#!/usr/bin/env bash
# Experiment D1: committed period-public-key reference updates (state-only).
# Existing Fabric test-network, mychannel, hierauth; never resets or redeploys.
set -euo pipefail
exec python3 - "$@" <<'PY'
import base64
import csv
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import uuid

HOME = Path.home()
TESTNET = HOME / "fabric-samples/test-network"
PROJECT = HOME / "hierauth-experiment"
CHANNEL = "mychannel"
CC = "hierauth"
PEERS = ("localhost:7051", "localhost:9051")
CORE = ("orderer.example.com", "peer0.org1.example.com", "peer0.org2.example.com")
DOMAINS, DEPTH, USERS = 32, 4, 2
REPEATS, WARMUP, MEASURED = 3, 1, 10
COOLDOWN = 10
ENTITIES = (("DM", "TARGET"), ("CS", "CS_TARGET"))
OLD_SID = "n32d4b1126104546y2xf5N"
PEER = TESTNET.parent / "bin/peer"
TRANSLATOR = TESTNET.parent / "bin/configtxlator"
ORG1 = TESTNET / "organizations/peerOrganizations/org1.example.com"
ORG2 = TESTNET / "organizations/peerOrganizations/org2.example.com"
CAS = {
    PEERS[0]: ORG1 / "peers/peer0.org1.example.com/tls/ca.crt",
    PEERS[1]: ORG2 / "peers/peer0.org2.example.com/tls/ca.crt",
}
ORDERER_CA = TESTNET / "organizations/ordererOrganizations/example.com/orderers/orderer.example.com/msp/tlscacerts/tlsca.example.com-cert.pem"
MSP = ORG1 / "users/Admin@org1.example.com/msp"
ENV = os.environ.copy()
ENV.update({
    "PATH": str(PEER.parent) + os.pathsep + ENV.get("PATH", ""),
    "FABRIC_CFG_PATH": str(TESTNET.parent / "config"),
    "CORE_PEER_TLS_ENABLED": "true",
    "CORE_PEER_LOCALMSPID": "Org1MSP",
    "CORE_PEER_MSPCONFIGPATH": str(MSP),
    "CORE_PEER_TLS_ROOTCERT_FILE": str(CAS[PEERS[0]]),
    "CORE_PEER_ADDRESS": PEERS[0],
    "FABRIC_LOGGING_SPEC": "info",
})
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
COMMIT_RE = re.compile(
    r"txid\s*\[([0-9a-fA-F]{64})\]\s*committed with status\s*\(([^)]+)\)\s*at\s+(\S+)",
    re.I,
)

def now():
    return dt.datetime.now().astimezone().isoformat(timespec="milliseconds")

def require(cond, message):
    if not cond:
        raise RuntimeError(message)

def ctor(*args):
    return json.dumps({"Args": [str(x) for x in args]}, separators=(",", ":"))

def commit_id(output):
    hits = COMMIT_RE.findall(ANSI.sub("", output))
    ids = {tx.lower() for tx, _, _ in hits}
    require(len(ids) == 1, "Cannot identify one committed transaction ID")
    require(all(status == "VALID" for _, status, _ in hits), "Non-VALID commit")
    addresses = {address for _, _, address in hits}
    require(set(PEERS).issubset(addresses),
            "Missing VALID confirmation from one of the two peers")
    return ids.pop()

def expected_period(kind, entity, period):
    if period == 1:
        public = ("PUBLIC_CS_TARGET_PERIOD_1" if kind == "CS" and entity == "CS_TARGET"
                  else f"PUBLIC_{kind}_{entity}_PERIOD_1")
        signature = "UNVERIFIED_DEMO_REFERENCE"
    else:
        public = f"DEMO_PUBLIC_{kind}_{entity}_PERIOD_{period}"
        signature = f"DEMO_SIGNATURE_{kind}_{entity}_PERIOD_{period}"
    return dict(entityType=kind, entityId=entity, period=period,
                publicKeyRef=public, signatureRef=signature)

def seed_args(sid):
    # The deployed Fabric Contract API exposes three arguments for InitScenario.
    # The fourth JavaScript argument defaults to two users per domain.
    require(USERS == 2, "This deployed InitScenario requires the default of two users per domain")
    return ("InitScenario", sid, str(DOMAINS), str(DEPTH))

def rotate_args(sid, kind, entity, period):
    state = expected_period(kind, entity, period)
    return ("RotatePeriodKey", sid, kind, entity, str(period),
            state["publicKeyRef"], state["signatureRef"])

def parse_block(block, txid, expected):
    # configtxlator deep-decodes a common.Block. KVWrite.value is base64.
    items = block["data"]["data"]
    matching = [(i, x["payload"]) for i, x in enumerate(items)
                if x["payload"]["header"]["channel_header"].get("tx_id", "").lower() == txid]
    require(len(matching) == 1, "Expected exactly one matching transaction in block")
    index, payload = matching[0]
    writes = {}
    for action in payload["data"]["actions"]:
        extension = action["payload"]["action"]["proposal_response_payload"]["extension"]
        for ns in extension["results"]["ns_rwset"]:
            if ns["namespace"] != CC:
                continue
            for write in ns["rwset"].get("writes", []):
                k = write["key"]
                if k in expected:
                    require(not write.get("is_delete", False), f"Unexpected deletion: {k}")
                    require(k not in writes, f"Duplicate key in transaction: {k}")
                    value = json.loads(base64.b64decode(write["value"], validate=True))
                    require(value == expected[k], f"Unexpected committed value: {k}")
                    writes[k] = value
    require(set(writes) == set(expected), "Expected period state missing from committed write set")
    # Also check the transaction filter when the block decoder exposes its raw bytes.
    metadata = block.get("metadata", {}).get("metadata", [])
    if len(metadata) > 2 and isinstance(metadata[2], str):
        flags = base64.b64decode(metadata[2], validate=True)
        require(index < len(flags) and flags[index] == 0,
                "Transaction filter does not mark the transaction VALID")
    return str(block["header"]["number"])

def percentile(values, p):
    values = sorted(values)
    if not values:
        return ""
    position = (len(values) - 1) * p
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)
    return round(values[lower] + (values[upper] - values[lower]) * (position - lower), 3)

def self_test():
    require(json.loads(ctor(*seed_args("D1_test"))) ==
            {"Args": ["InitScenario", "D1_test", "32", "4"]},
            "InitScenario ABI regression: expected exactly three business parameters")
    require(expected_period("DM", "TARGET", 1)["publicKeyRef"] == "PUBLIC_DM_TARGET_PERIOD_1", "DM seed mismatch")
    require(expected_period("CS", "CS_TARGET", 1)["publicKeyRef"] == "PUBLIC_CS_TARGET_PERIOD_1", "CS seed mismatch")
    txid = "a" * 64
    output = "\n".join(f"INFO txid [{txid}] committed with status (VALID) at {p}" for p in PEERS)
    require(commit_id(output) == txid, "Commit parser failed")
    try:
        commit_id(output.splitlines()[0])
    except RuntimeError:
        pass
    else:
        raise RuntimeError("Missing peer confirmation was accepted")
    key = "period~test~DM_TARGET"
    val = expected_period("DM", "TARGET", 2)
    write = {"key": key, "is_delete": False,
             "value": base64.b64encode(json.dumps(val).encode()).decode()}
    extension = {"results": {"ns_rwset": [{"namespace": CC, "rwset": {"writes": [write]}}]}}
    action = {"payload": {"action": {"proposal_response_payload": {"extension": extension}}}}
    payload = {"header": {"channel_header": {"tx_id": txid}},
               "data": {"actions": [action]}}
    block = {"header": {"number": "123"}, "data": {"data": [{"payload": payload}]},
             "metadata": {"metadata": ["", "", "AA=="]}}
    require(parse_block(block, txid, {key: val}) == "123", "Write-set parser failed")
    try:
        parse_block(block, txid, {key: expected_period("DM", "TARGET", 3)})
    except RuntimeError:
        pass
    else:
        raise RuntimeError("Incorrect period was accepted")
    require(percentile([1, 2, 3], .95) == 2.9, "Percentile test failed")
    print("SELF_TEST=PASS", flush=True)

class Experiment:
    fields = ["repeat", "scenario", "entity_type", "entity_id", "phase",
              "sample", "old_period", "new_period", "started_at", "finished_at",
              "commit_latency_ms", "invoke_rc", "txid", "commit_both_peers",
              "org1_block", "org2_block", "write_set_verified", "status", "error"]

    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="hierauth-D1-" +
                    dt.datetime.now().strftime("%Y%m%d_%H%M%S") + "-", dir=HOME))
        self.logs = self.root / "logs"
        self.blocks = self.root / "blocks"
        self.logs.mkdir()
        self.blocks.mkdir()
        self.rows = []
        self.monitor = None
        self.monitor_file = None
        self.status = "INCOMPLETE"
        self.reason = "Experiment has not finished"
        self.command_index = 0
        self.t0 = now()
        self.tag = uuid.uuid4().hex[:10]
        self.manifest = {
            "experiment": "D1", "script_revision": "v2", "init_business_arguments": 3, "scope": "state-only period-public-key reference publication",
            "channel": CHANNEL, "chaincode": CC, "peers": PEERS,
            "domains": DOMAINS, "depth": DEPTH, "users_per_domain": USERS,
            "repetitions": REPEATS, "warmup_per_entity_per_repeat": WARMUP,
            "measured_per_entity_per_repeat": MEASURED, "planned_measured": 60,
            "cooldown_seconds": COOLDOWN, "start": self.t0,
            "measurement": "peer CLI process launch through exit after VALID commit at both peers; includes client, endorsement, ordering, validation, commit and event notification",
            "exclusions": "initialization, block verification, post-commit probes, warm-up",
            "signature_refs_are_placeholders": True, "scenarios": [],
        }
        self.write_manifest()
        with (self.root / "samples.csv").open("w", newline="", encoding="utf-8") as f:
            csv.DictWriter(f, fieldnames=self.fields).writeheader()

    def say(self, message):
        line = f"[{now()}] {message}"
        print(line, flush=True)
        with (self.root / "run.log").open("a", encoding="utf-8") as f:
            f.write(line + "\n")

    def event(self, name, **data):
        with (self.root / "events.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps({"timestamp": now(), "event": name, **data},
                               ensure_ascii=False) + "\n")

    def write_manifest(self):
        (self.root / "manifest.json").write_text(
            json.dumps(self.manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def command(self, label, args, timeout=120, env=None):
        self.command_index += 1
        base = self.logs / f"{self.command_index:04d}-{label}"
        args = [str(x) for x in args]
        started = now()
        t = time.perf_counter()
        try:
            process = subprocess.run(args, cwd=TESTNET, env=env or ENV,
                                     capture_output=True, timeout=timeout)
            rc, stdout, stderr = process.returncode, process.stdout, process.stderr
        except subprocess.TimeoutExpired as e:
            rc, stdout, stderr = 124, e.stdout or b"", e.stderr or b""
        elapsed = (time.perf_counter() - t) * 1000
        finished = now()
        base.with_suffix(".stdout").write_bytes(stdout)
        base.with_suffix(".stderr").write_bytes(stderr)
        base.with_suffix(".json").write_text(json.dumps({
            "args": args, "started": started, "finished": finished,
            "elapsed_ms": round(elapsed, 3), "rc": rc,
        }, indent=2), encoding="utf-8")
        return rc, stdout, stderr, elapsed, started, finished

    @staticmethod
    def ok(result, label):
        require(result[0] == 0, f"{label}: command failed (rc={result[0]}); see logs")
        return result

    def query(self, label, peer, *args, cc=CC, hexout=False, allow_fail=False):
        env = dict(ENV, CORE_PEER_ADDRESS=peer, CORE_PEER_TLS_ROOTCERT_FILE=str(CAS[peer]))
        command = [PEER, "chaincode", "query", "-C", CHANNEL, "-n", cc,
                   "-c", ctor(*args)]
        if hexout:
            command.append("--hex")
        result = self.command(label, command, timeout=120, env=env)
        if not allow_fail:
            self.ok(result, label)
        return result

    def invoke(self, label, *args):
        return self.command(label, [PEER, "chaincode", "invoke",
            "-o", "localhost:7050", "--ordererTLSHostnameOverride", "orderer.example.com",
            "--tls", "--cafile", ORDERER_CA, "-C", CHANNEL, "-n", CC,
            "--peerAddresses", PEERS[0], "--tlsRootCertFiles", CAS[PEERS[0]],
            "--peerAddresses", PEERS[1], "--tlsRootCertFiles", CAS[PEERS[1]],
            "--waitForEvent", "--waitForEventTimeout", "60s", "-c", ctor(*args)],
            timeout=120)

    def get_block(self, label, peer, txid, expected):
        r = self.query(label + "-qscc", peer, "GetBlockByTxID", CHANNEL, txid,
                       cc="qscc", hexout=True)
        raw = r[1].decode("ascii").strip()
        require(bool(re.fullmatch(r"[0-9a-fA-F]+", raw)) and len(raw) % 2 == 0,
                f"{label}: QSCC output is not a hexadecimal block")
        pb = self.blocks / (label + ".pb")
        js = self.blocks / (label + ".json")
        pb.write_bytes(bytes.fromhex(raw))
        self.ok(self.command(label + "-decode",
                            [TRANSLATOR, "proto_decode", "--input", pb,
                             "--type", "common.Block", "--output", js]), label + "-decode")
        return parse_block(json.loads(js.read_text(encoding="utf-8")), txid, expected)

    def auth(self, sid, label):
        for i, peer in enumerate(PEERS, 1):
            r = self.query(f"{label}-org{i}", peer, "EvaluateAuthorizationState", sid,
                           f"U_SRC{DEPTH}_0", "TARGET", "CS_TARGET", "DATA_TARGET", "ROOT",
                           '["A","B"]', "0", "4102444800")
            decision = json.loads(r[1])
            require(decision.get("allowed") is True and decision.get("reason") == "OK"
                    and decision.get("scenario") == sid
                    and decision.get("sourceDepth") == DEPTH
                    and decision.get("nearestCommonParent") == "ROOT"
                    and decision.get("stateReads") == DEPTH + 7,
                    f"{label}: unexpected authorization result on {peer}")
        self.event("authorization_verified", scenario=sid, label=label)

    def probe_period(self, sid, kind, entity, period, label):
        # A peer CLI query only simulates; it never orders or commits a transaction.
        # Equal period MUST be rejected with the actual contract reason.
        # Next period MUST simulate successfully, without persisting anything.
        for i, peer in enumerate(PEERS, 1):
            old = self.query(f"{label}-equal-org{i}", peer,
                             *rotate_args(sid, kind, entity, period), allow_fail=True)
            combined = (old[1] + old[2]).decode("utf-8", errors="replace")
            require(old[0] not in (0, 124) and "New period must increase" in combined,
                    f"{label}: equal-period rejection not verified on {peer}")
            new = self.query(f"{label}-next-org{i}", peer,
                             *rotate_args(sid, kind, entity, period + 1))
            result = json.loads(new[1])
            require(result.get("entityType") == kind and result.get("entityId") == entity
                    and result.get("period") == period + 1,
                    f"{label}: next-period simulation not verified on {peer}")
        self.event("period_boundary_verified", scenario=sid, entity_type=kind,
                   entity_id=entity, period=period, label=label)

    def snapshot(self, label):
        # Supplemental resource data must not alter the success criterion.
        if shutil.which("docker"):
            try:
                r = self.command(label + "-docker", ["docker", "stats", "--no-stream"], timeout=15)
                if r[0] != 0:
                    self.say(f"WARNING: resource snapshot {label} failed; see logs")
            except Exception as e:
                self.say(f"WARNING: resource snapshot {label}: {e}")

    def preflight(self):
        for path in [TESTNET, PEER, TRANSLATOR, ORDERER_CA, MSP,
                     TESTNET.parent / "config/core.yaml", *CAS.values()]:
            require(path.exists(), f"Required path not found: {path}")
        require(os.access(PEER, os.X_OK) and os.access(TRANSLATOR, os.X_OK),
                "peer/configtxlator not executable")
        require(shutil.which("docker"), "docker not found")
        self.ok(self.command("peer-version", [PEER, "version"]), "peer version")
        self.ok(self.command("configtxlator-version", [TRANSLATOR, "version"]),
                "configtxlator version")
        for name in CORE:
            r = self.ok(self.command("inspect-" + name, ["docker", "inspect",
                     "--format", "{{.State.Running}}", name], timeout=15), name)
            require(r[1].strip() == b"true", f"Container not running: {name}")
        self.ok(self.command("docker-ps", ["docker", "ps", "--format",
                        "table {{.Names}}\t{{.Status}}"], timeout=15), "docker ps")
        self.command("free", ["free", "-h"], timeout=15)
        self.command("uptime", ["uptime"], timeout=15)
        source = PROJECT / "chaincode/lib/hierauth.js"
        if source.exists():
            self.manifest["local_chaincode_sha256"] = hashlib.sha256(source.read_bytes()).hexdigest()
        self.write_manifest()
        self.auth(OLD_SID, "preflight-old-scenario")
        self.say("PREFLIGHT=PASS; old experiment scenario queried read-only on both peers")

    def start_monitor(self):
        if shutil.which("vmstat"):
            self.monitor_file = (self.root / "vmstat.txt").open("w", encoding="utf-8")
            self.monitor = subprocess.Popen(["vmstat", "-t", "1"], stdout=self.monitor_file,
                                           stderr=subprocess.STDOUT)
        else:
            self.say("WARNING: vmstat unavailable")

    def seed(self, repeat, sid):
        self.manifest["scenarios"].append(sid)
        self.write_manifest()
        label = f"r{repeat}-seed"
        r = self.ok(self.invoke(label, *seed_args(sid)), label)
        txid = commit_id((r[1] + r[2]).decode("utf-8", errors="replace"))
        expected = {f"period~{sid}~{kind}_{entity}": expected_period(kind, entity, 1)
                    for kind, entity in ENTITIES}
        blocks = []
        for i, peer in enumerate(PEERS, 1):
            blocks.append(self.get_block(f"{label}-org{i}", peer, txid, expected))
            meta = json.loads(self.query(f"{label}-meta-org{i}", peer, "GetScenario", sid)[1])
            require(meta.get("id") == sid and meta.get("domainCount") == DOMAINS
                    and meta.get("maxDepth") == DEPTH and meta.get("usersPerDomain") == USERS
                    and sum(len(v) for v in meta["usersByDomain"].values()) == DOMAINS * USERS,
                    "Scenario metadata validation failed")
        require(blocks[0] == blocks[1], "Peers disagree on initialization block number")
        self.auth(sid, label + "-auth")
        self.event("scenario_initialized", scenario=sid, repeat=repeat, txid=txid,
                   block=blocks[0])
        self.say(f"SCENARIO_VALIDATION=PASS {sid}")

    def record(self, row):
        self.rows.append(dict(row))
        with (self.root / "samples.csv").open("a", newline="", encoding="utf-8") as f:
            csv.DictWriter(f, fieldnames=self.fields).writerow(row)
            f.flush()
            os.fsync(f.fileno())

    def rotate(self, repeat, sid, kind, entity, phase, sample, period):
        label = f"r{repeat}-{kind}-{phase}-{sample:02d}"
        row = dict.fromkeys(self.fields, "")
        row.update(repeat=repeat, scenario=sid, entity_type=kind, entity_id=entity,
                   phase=phase, sample=sample, old_period=period-1, new_period=period,
                   status="FAIL_OR_UNKNOWN", commit_both_peers=0, write_set_verified=0)
        self.event("invoke_start", label=label, scenario=sid, period=period)
        try:
            r = self.invoke(label, *rotate_args(sid, kind, entity, period))
            row.update(invoke_rc=r[0], commit_latency_ms=round(r[3], 3),
                       started_at=r[4], finished_at=r[5])
            self.ok(r, label)
            txid = commit_id((r[1] + r[2]).decode("utf-8", errors="replace"))
            row.update(txid=txid, commit_both_peers=1)
            expected = {f"period~{sid}~{kind}_{entity}": expected_period(kind, entity, period)}
            row["org1_block"] = self.get_block(label + "-org1", PEERS[0], txid, expected)
            row["org2_block"] = self.get_block(label + "-org2", PEERS[1], txid, expected)
            require(row["org1_block"] == row["org2_block"], "Peers disagree on block number")
            row.update(write_set_verified=1, status="PASS")
            self.say(f"{label}: period {period-1}->{period}, {r[3]:.3f} ms, VALID on both peers")
        except BaseException as e:
            row["error"] = str(e) or type(e).__name__
            raise
        finally:
            self.record(row)
            self.event("invoke_finished", label=label, status=row["status"], txid=row["txid"],
                       latency_ms=row["commit_latency_ms"])

    def run(self):
        self.preflight()
        self.start_monitor()
        self.say("D1 START: 3 independent scenarios; 60 measured writes, 6 warm-up writes")
        for repeat in range(1, REPEATS + 1):
            sid = f"D1r{repeat}_{self.tag}"
            self.say(f"===== REPETITION {repeat}/{REPEATS}: {sid} =====")
            self.snapshot(f"r{repeat}-before")
            self.seed(repeat, sid)
            # Alternate the entity order to reduce systematic start-order bias.
            entities = ENTITIES if repeat % 2 else ENTITIES[::-1]
            for kind, entity in entities:
                self.probe_period(sid, kind, entity, 1, f"r{repeat}-{kind}-initial")
                self.rotate(repeat, sid, kind, entity, "warmup", 1, 2)
                for sample in range(1, MEASURED + 1):
                    self.rotate(repeat, sid, kind, entity, "measured", sample, 2 + sample)
                self.probe_period(sid, kind, entity, 2 + MEASURED, f"r{repeat}-{kind}-final")
            self.auth(sid, f"r{repeat}-final-auth")
            self.snapshot(f"r{repeat}-after")
            if repeat < REPEATS:
                self.say(f"Cooldown {COOLDOWN} seconds")
                time.sleep(COOLDOWN)
        formal = [x for x in self.rows if x["phase"] == "measured"]
        require(len(formal) == 60 and all(x["status"] == "PASS" for x in formal),
                "Measured sample count or verification mismatch")
        require(len({x["txid"] for x in self.rows}) == len(self.rows), "Repeated transaction ID")
        self.status = "PASS"
        self.reason = "All planned rotations committed and verified; all boundary and authorization probes passed"
        self.say("CAMPAIGN_VALIDATION=PASS")

    def summarize(self):
        formal = [x for x in self.rows if x["phase"] == "measured"]
        columns = ["entity_type", "repeat", "planned", "attempted", "verified",
                   "verified_rate_pct", "mean_ms", "median_ms", "p95_ms", "p99_ms",
                   "min_ms", "max_ms", "sample_sd_ms"]
        for filename, repeat_groups in [("by_entity.csv", ["ALL"]),
                                        ("per_repeat.csv", [1, 2, 3])]:
            with (self.root / filename).open("w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=columns)
                w.writeheader()
                for kind, _ in ENTITIES:
                    for group in repeat_groups:
                        rows = [x for x in formal if x["entity_type"] == kind and
                                (group == "ALL" or x["repeat"] == group)]
                        good = [x["commit_latency_ms"] for x in rows if x["status"] == "PASS"]
                        planned = MEASURED * (REPEATS if group == "ALL" else 1)
                        w.writerow(dict(entity_type=kind, repeat=group, planned=planned,
                             attempted=len(rows), verified=len(good),
                             verified_rate_pct=round(len(good)*100/len(rows), 3) if rows else "",
                             mean_ms=round(statistics.mean(good), 3) if good else "",
                             median_ms=round(statistics.median(good), 3) if good else "",
                             p95_ms=percentile(good, .95), p99_ms=percentile(good, .99),
                             min_ms=min(good) if good else "", max_ms=max(good) if good else "",
                             sample_sd_ms=round(statistics.stdev(good), 3) if len(good)>1 else ""))

    def finish(self):
        if self.monitor:
            self.monitor.terminate()
            try:
                self.monitor.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.monitor.kill()
                self.monitor.wait()
        if self.monitor_file:
            self.monitor_file.close()
        self.summarize()
        self.manifest.update(status=self.status, reason=self.reason, finish=now(),
                             measured_attempts=sum(r["phase"] == "measured" for r in self.rows),
                             measured_verified=sum(r["phase"] == "measured" and r["status"] == "PASS"
                                                   for r in self.rows))
        self.write_manifest()
        (self.root / "stop-reason.txt").write_text(self.status + "\n" + self.reason + "\n",
                                                  encoding="utf-8")
        # Preserve diagnostics, including partial data after a failure. No cleanup of ledger.
        if TESTNET.is_dir() and shutil.which("docker"):
            for name in CORE:
                try:
                    self.command("final-" + name, ["docker", "logs", "--tail", "100", name], timeout=15)
                except Exception as e:
                    self.say(f"WARNING: final docker logs: {e}")
        self.say(f"FINAL_STATUS={self.status}: {self.reason}")
        archive = self.root.with_name(self.root.name + "-results.tar.gz")
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(self.root, arcname=self.root.name)
        print(f"RESULT_ARCHIVE={archive}", flush=True)

if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        sys.exit(0)
    if sys.argv[1:]:
        sys.exit("Usage: bash run_hierauth_D1_period_rotation_v2.sh [--self-test]")
    self_test()
    experiment = Experiment()
    print(f"RESULT_DIR={experiment.root}", flush=True)
    exit_code = 0
    try:
        experiment.run()
    except BaseException as e:
        experiment.status = "INCOMPLETE"
        experiment.reason = str(e) or type(e).__name__
        (experiment.root / "error.txt").write_text(traceback.format_exc(), encoding="utf-8")
        experiment.say("STOP: " + experiment.reason)
        exit_code = 130 if isinstance(e, KeyboardInterrupt) else 1
    finally:
        experiment.finish()
    sys.exit(exit_code)
PY
