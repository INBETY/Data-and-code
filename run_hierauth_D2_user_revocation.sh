#!/usr/bin/env bash
# D2: user-revocation commit and observed authorization-denial latency.
# Only creates fresh D2 scenarios on the existing Fabric channel.
set -euo pipefail
exec python3 - "$@" <<'PY'
import base64, csv, hashlib, json, math, os, random, re, shutil, statistics
import subprocess, sys, tarfile, tempfile, time, uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def stamp():
    return datetime.now().astimezone().isoformat(timespec="milliseconds")

def elapsed(start, end):
    return (end-start)*1000.0

def decode64(s):
    return json.loads(base64.b64decode(s, validate=True))

def args_json(*args):
    return json.dumps({"Args": list(args)}, separators=(",", ":"))

def block_tx(block, txid):
    envelopes = block["data"]["data"]
    indices = [i for i,e in enumerate(envelopes)
               if e["payload"]["header"]["channel_header"]["tx_id"] == txid]
    require(len(indices)==1, "Transaction missing or duplicated in block")
    i = indices[0]
    header = envelopes[i]["payload"]["header"]["channel_header"]
    require(header["channel_id"]=="mychannel", "Wrong channel")
    valid = base64.b64decode(block["metadata"]["metadata"][2], validate=True)
    require(len(valid)==len(envelopes) and valid[i]==0, "Non-VALID transaction")
    actions = envelopes[i]["payload"]["data"]["actions"]
    require(len(actions)==1, "Unexpected action count")
    ext = actions[0]["payload"]["action"]["proposal_response_payload"]["extension"]
    require(ext["chaincode_id"]["name"]=="hierauth", "Wrong chaincode")
    require(ext["response"]["status"]==200, "Chaincode response not 200")
    namespaces = ext["results"]["ns_rwset"]
    ns = [x for x in namespaces if x["namespace"]=="hierauth"]
    require(len(ns)==1, "Missing/duplicated hierauth write set")
    writes = ns[0]["rwset"]["writes"]
    require(all(not w["is_delete"] for w in writes), "Unexpected deleted state")
    require(len({w["key"] for w in writes})==len(writes), "Duplicate write key")
    event = ext["events"]
    require(event["tx_id"]==txid and event["chaincode_id"]=="hierauth",
            "Wrong chaincode event origin")
    return str(block["header"]["number"]), {w["key"]:decode64(w["value"]) for w in writes}, event["event_name"], decode64(event["payload"])

def auth_ok(obj, sid, allowed):
    require(obj.get("scenario")==sid and obj.get("phase")=="combined",
            "Unexpected authorization response")
    require(obj.get("allowed") is allowed, "Unexpected decision: "+str(obj))
    require(obj.get("reason")==("OK" if allowed else "USER_REVOKED"),
            "Unexpected authorization reason: "+str(obj))
    if allowed:
        require(obj.get("sourceDepth")==4 and obj.get("targetDepth")==1
                and obj.get("nearestCommonParent")=="ROOT" and obj.get("stateReads")==11,
                "Unexpected allowed-path state: "+str(obj))

def quantile(values, p):
    s=sorted(values)
    i=(len(s)-1)*p
    a=math.floor(i); b=math.ceil(i)
    return s[a]+(s[b]-s[a])*(i-a)

def commit_txid(stderr):
    matches = re.findall(r"txid\s*\[([0-9a-fA-F]{64})\]\s+committed with status\s*\(VALID\)\s+at\s+(localhost:(?:7051|9051))", stderr)
    require(len(matches)==2 and len({x[0] for x in matches})==1 and
            {x[1] for x in matches}=={"localhost:7051","localhost:9051"},
            "Missing unambiguous VALID confirmation from both peers")
    return matches[0][0]

def self_test():
    sid="D2_test"; uid="U_SRC4_0"; txid="a"*64
    b64=lambda x:base64.b64encode(json.dumps(x).encode()).decode()
    user={"id":uid,"homeDomain":"SRC4","attributes":["A","B"],
          "revoked":True,"needsRekey":False,"keyStateVersion":1}
    ext={"chaincode_id":{"name":"hierauth"},"response":{"status":200},
         "results":{"ns_rwset":[{"namespace":"hierauth","rwset":{"writes":[
             {"key":f"user~{sid}~{uid}","is_delete":False,"value":b64(user)}]}}]},
         "events":{"tx_id":txid,"chaincode_id":"hierauth","event_name":"UserRevoked",
                   "payload":b64({"sid":sid,"userId":uid})}}
    block={"header":{"number":"5"},"metadata":{"metadata":["","","AA=="]},
           "data":{"data":[{"payload":{"header":{"channel_header":{"tx_id":txid,"channel_id":"mychannel"}},
                       "data":{"actions":[{"payload":{"action":{"proposal_response_payload":{"extension":ext}}}}]}}}]}}
    assert block_tx(block,txid)==("5",{f"user~{sid}~{uid}":user},"UserRevoked",{"sid":sid,"userId":uid})
    block["metadata"]["metadata"][2]="AQ=="
    try:
        block_tx(block,txid)
    except RuntimeError:
        pass
    else:
        raise AssertionError("Invalid block accepted")
    assert json.loads(args_json("InitScenario",sid,"32","4"))["Args"]==["InitScenario",sid,"32","4"]
    assert json.loads(args_json("RevokeUser",sid,uid))["Args"]==["RevokeUser",sid,uid]
    auth_ok({"scenario":sid,"phase":"combined","allowed":False,"reason":"USER_REVOKED"},sid,False)
    assert commit_txid("\n".join(f"txid [{txid}] committed with status (VALID) at localhost:{p}" for p in [7051,9051]))==txid
    assert quantile([1,2,3],.95)==2.9
    print("SELF_TEST=PASS",flush=True)

self_test()
if sys.argv[1:]==["--self-test"]:
    sys.exit(0)
require(not sys.argv[1:], "Usage: bash run_hierauth_D2_user_revocation.sh [--self-test]")

HOME=Path.home()
NET=HOME/"fabric-samples"/"test-network"
PEER=NET.parent/"bin"/"peer"
DECODER=NET.parent/"bin"/"configtxlator"
ORGDIR=NET/"organizations"/"peerOrganizations"
CA={i:ORGDIR/f"org{i}.example.com"/"peers"/f"peer0.org{i}.example.com"/"tls"/"ca.crt" for i in (1,2)}
MSP={i:ORGDIR/f"org{i}.example.com"/"users"/f"Admin@org{i}.example.com"/"msp" for i in (1,2)}
ORDERER_CA=NET/"organizations"/"ordererOrganizations"/"example.com"/"orderers"/"orderer.example.com"/"msp"/"tlscacerts"/"tlsca.example.com-cert.pem"
ADDRESS={1:"localhost:7051",2:"localhost:9051"}
OLD="n32d4b1126104546y2xf5N"
OUT=Path(tempfile.mkdtemp(prefix="hierauth-D2-"+datetime.now().strftime("%Y%m%d_%H%M%S")+"-",dir=str(HOME)))
for folder in ("logs","blocks"):
    (OUT/folder).mkdir()
RUNID=uuid.uuid4().hex[:10]
FIELDS=["repeat","scenario","phase","sample","user_id","home_domain","sentinel_user",
        "started_at","finished_at","commit_latency_ms","invoke_rc","txid","commit_both_peers",
        "org1_deny_query_ms","org2_deny_query_ms","org1_commit_to_denial_ms","org2_commit_to_denial_ms",
        "both_commit_to_denial_ms","both_invoke_to_denial_ms","org1_block","org2_block",
        "write_set_verified","post_user_state_verified","sentinel_allowed_both",
        "duplicate_revoke_rejected_both","status","error"]
rows=[]
vm=None
vmfile=None
manifest={"experiment":"D2","script_revision":"v1","channel":"mychannel","chaincode":"hierauth",
          "domains":32,"depth":4,"users_per_domain":2,"repetitions":3,
          "warmup_per_repeat":1,"measured_per_repeat":10,"planned_measured":30,
          "cooldown_seconds":10,"peers":list(ADDRESS.values()),"scenarios":[],
          "start":stamp(),"status":"INCOMPLETE",
          "measurement":"Sequential RevokeUser CLI launch to exit after VALID on both peers; immediate concurrent read-only authorization queries to both peers; verified denial time includes CLI and probe overhead.",
          "exclusions":"seed, warmup, pre-checks, QSCC verification, post-state/control/duplicate checks",
          "scope":"On-chain user revocation and authorization-state enforcement; not cryptographic revocation or ciphertext invalidation"}

def log(msg):
    line=f"[{stamp()}] {msg}"
    print(line,flush=True)
    with (OUT/"run.log").open("a",encoding="utf-8") as f:
        f.write(line+"\n")

def event(name, **data):
    with (OUT/"events.jsonl").open("a",encoding="utf-8") as f:
        f.write(json.dumps({"timestamp":stamp(),"event":name,**data})+"\n")

def env_for(peer, identity=None):
    org=peer if identity is None else identity
    e=os.environ.copy()
    e.update({"PATH":str(PEER.parent)+":"+e.get("PATH",""),
              "FABRIC_CFG_PATH":str(NET.parent/"config"),"CORE_PEER_TLS_ENABLED":"true",
              "CORE_PEER_ADDRESS":ADDRESS[peer],"CORE_PEER_LOCALMSPID":f"Org{org}MSP",
              "CORE_PEER_MSPCONFIGPATH":str(MSP[org]),"CORE_PEER_TLS_ROOTCERT_FILE":str(CA[peer])})
    return e

def run(label, argv, env=None, timeout=90):
    argv=[str(x) for x in argv]
    start_wall=stamp(); start=time.perf_counter()
    try:
        p=subprocess.run(argv,cwd=str(NET),env=env,capture_output=True,timeout=timeout)
        rc=p.returncode; out=p.stdout; err=p.stderr
    except subprocess.TimeoutExpired as ex:
        rc=124; out=ex.stdout or b""; err=(ex.stderr or b"")+b"\nCOMMAND TIMEOUT\n"
    except OSError as ex:
        rc=127; out=b""; err=str(ex).encode()
    end=time.perf_counter(); finish_wall=stamp()
    (OUT/"logs"/(label+".stdout")).write_bytes(out)
    (OUT/"logs"/(label+".stderr")).write_bytes(err)
    info={"args":argv,"started":start_wall,"finished":finish_wall,
          "elapsed_ms":round(elapsed(start,end),3),"rc":rc}
    (OUT/"logs"/(label+".json")).write_text(json.dumps(info,indent=2)+"\n")
    return {**info,"out":out,"err":err,"start_mono":start,"end_mono":end}

def check(result,label):
    require(result["rc"]==0,f"{label} failed (rc={result['rc']}): "+result["err"].decode(errors="replace")[-1200:])
    return result

def query(label, org, args, identity=None, cc="hierauth", extra=()):
    return run(label,[PEER,"chaincode","query","-C","mychannel","-n",cc,
                      "-c",args_json(*args),*extra],env_for(org,identity),timeout=30)

def json_query(label,org,args):
    result=check(query(label,org,args),label)
    return json.loads(result["out"]),result

def auth(label, org, sid, uid, allowed):
    obj,res=json_query(label,org,["EvaluateAuthorizationState",sid,uid,"TARGET",
                                  "CS_TARGET","DATA_TARGET","ROOT",'["A","B"]',"0","4102444800"])
    auth_ok(obj,sid,allowed)
    return res

def both_auth(label,sid,uid,allowed):
    # Parallel independent CLI calls; both results must be actual JSON decisions.
    with ThreadPoolExecutor(max_workers=2) as pool:
        fs={i:pool.submit(auth,f"{label}-org{i}",i,sid,uid,allowed) for i in (1,2)}
        return {i:fs[i].result() for i in (1,2)}

def both_get(label,args):
    a,_=json_query(label+"-org1",1,args)
    b,_=json_query(label+"-org2",2,args)
    require(a==b,"Peer state mismatch: "+label)
    return a

def invoke(label,args):
    return run(label,[PEER,"chaincode","invoke","-o","localhost:7050",
             "--ordererTLSHostnameOverride","orderer.example.com","--tls","--cafile",ORDERER_CA,
             "-C","mychannel","-n","hierauth",
             "--peerAddresses",ADDRESS[1],"--tlsRootCertFiles",CA[1],
             "--peerAddresses",ADDRESS[2],"--tlsRootCertFiles",CA[2],
             "--waitForEvent","--waitForEventTimeout","60s","-c",args_json(*args)],
             env_for(1),timeout=90)

def committed_blocks(label,txid):
    blocks=[]
    for i in (1,2):
        q=check(query(f"{label}-qscc-org{i}",i,["GetBlockByTxID","mychannel",txid],
                      cc="qscc",extra=("--hex",)),label)
        raw=bytes.fromhex(q["out"].decode().strip())
        pb=OUT/"blocks"/f"{label}-org{i}.pb"
        js=OUT/"blocks"/f"{label}-org{i}.json"
        pb.write_bytes(raw)
        check(run(f"{label}-decode-org{i}",[DECODER,"proto_decode","--input",pb,
                  "--type","common.Block","--output",js],env_for(i)),label)
        blocks.append(json.loads(js.read_text()))
    require(blocks[0]==blocks[1],"Decoded blocks differ between peers: "+label)
    return block_tx(blocks[0],txid)

def dump_rows():
    with (OUT/"samples.csv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=FIELDS)
        w.writeheader(); w.writerows(rows)

def summaries():
    metrics=["commit_latency_ms","both_commit_to_denial_ms","both_invoke_to_denial_ms",
             "org1_deny_query_ms","org2_deny_query_ms","org1_commit_to_denial_ms","org2_commit_to_denial_ms"]
    fields=["repeat","metric","planned","attempted","verified","verified_rate_pct",
            "mean_ms","median_ms","p95_ms","p99_ms","min_ms","max_ms","sample_sd_ms"]
    for filename,groups in [("summary.csv",["ALL"]),("per_repeat.csv",[1,2,3])]:
        with (OUT/filename).open("w",newline="",encoding="utf-8") as f:
            w=csv.DictWriter(f,fieldnames=fields); w.writeheader()
            for group in groups:
                rr=[r for r in rows if r["phase"]=="measured" and (group=="ALL" or r["repeat"]==group)]
                good=[r for r in rr if r["status"]=="PASS"]
                for metric in metrics:
                    v=[float(r[metric]) for r in good]
                    d={"repeat":group,"metric":metric,"planned":30 if group=="ALL" else 10,
                       "attempted":len(rr),"verified":len(good),
                       "verified_rate_pct":round(100*len(good)/len(rr),3) if rr else ""}
                    if v:
                        d.update({k:round(val,3) for k,val in {
                           "mean_ms":statistics.mean(v),"median_ms":statistics.median(v),
                           "p95_ms":quantile(v,.95),"p99_ms":quantile(v,.99),
                           "min_ms":min(v),"max_ms":max(v)}.items()})
                        if len(v)>1: d["sample_sd_ms"]=round(statistics.stdev(v),3)
                    w.writerow(d)

def preflight():
    for p in [PEER,DECODER,ORDERER_CA,*CA.values(),*MSP.values()]:
        require(p.exists(),"Missing required path: "+str(p))
    check(run("peer-version",[PEER,"version"],env_for(1)),"peer version")
    check(run("configtxlator-version",[DECODER,"version"],env_for(1)),"configtxlator version")
    for name in ("orderer.example.com","peer0.org1.example.com","peer0.org2.example.com"):
        r=check(run("inspect-"+name,["docker","inspect","--format","{{.State.Running}}",name]),name)
        require(r["out"].strip()==b"true",name+" is not running")
    check(run("docker-ps",["docker","ps"]),"docker ps")
    run("free",["free","-h"])
    run("uptime",["uptime"])
    source=HOME/"hierauth-experiment"/"chaincode"/"lib"/"hierauth.js"
    if source.is_file():
        manifest["local_chaincode_sha256"]=hashlib.sha256(source.read_bytes()).hexdigest()
    both_auth("preflight-old-scenario",OLD,"U_SRC4_0",True)
    log("PREFLIGHT=PASS")

def seed(repeat,sid):
    label=f"r{repeat}-seed"
    # Deployed Fabric contract metadata accepts THREE explicit business args.
    r=check(invoke(label,["InitScenario",sid,"32","4"]),label)
    tx=commit_txid(r["err"].decode(errors="replace"))
    number,writes,ename,payload=committed_blocks(label,tx)
    require(ename=="ScenarioInitialized" and payload=={"sid":sid,"count":32,"depth":4,"seededUsers":64},
            "Unexpected seed event")
    meta=both_get(label+"-meta",["GetScenario",sid])
    require(meta==writes.get(f"scenario~{sid}~META"),"Seed metadata does not match committed state")
    require(meta["domainCount"]==32 and meta["maxDepth"]==4 and meta["usersPerDomain"]==2
            and sum(map(len,meta["usersByDomain"].values()))==64,"Unexpected scenario scale")
    # Twelve eligible depth-4 users (SRC4 and five EX domains under SRC3).
    domains=[d for d in meta["domainIds"] if writes[f"domain~{sid}~{d}"]["depth"]==4]
    users=[u for d in domains for u in meta["usersByDomain"][d]]
    require(len(users)==12 and len(set(users))==12,"Unexpected depth-4 candidate count")
    rng=random.Random(20261126+repeat)
    rng.shuffle(users)
    sentinel=users[-1]; targets=users[:-1]
    require(len(targets)==11 and sentinel not in targets,"Incorrect sample plan")
    for u in users:
        both_auth(label+"-eligible-"+u,sid,u,True)
    event("scenario_initialized",repeat=repeat,scenario=sid,txid=tx,block=number,
          targets=targets,sentinel=sentinel)
    log(f"SCENARIO_VALIDATION=PASS {sid}; 12 eligible users")
    return targets,sentinel

def trial(repeat,sid,phase,sample,uid,sentinel):
    label=f"r{repeat}-{phase}-{sample:02d}"
    row={k:"" for k in FIELDS}
    row.update(repeat=repeat,scenario=sid,phase=phase,sample=sample,user_id=uid,
               sentinel_user=sentinel,status="INCOMPLETE")
    rows.append(row)
    try:
        before=both_get(label+"-pre-user",["GetUser",sid,uid])
        require(before.get("id")==uid and before.get("revoked") is False
                and before.get("needsRekey") is False,"Invalid baseline user state")
        row["home_domain"]=before["homeDomain"]
        both_auth(label+"-pre-auth",sid,uid,True)
        both_auth(label+"-pre-control",sid,sentinel,True)
        event("invoke_start",label=label,user=uid,scenario=sid)
        r=invoke(label,["RevokeUser",sid,uid])
        row.update(started_at=r["started"],finished_at=r["finished"],
                   commit_latency_ms=r["elapsed_ms"],invoke_rc=r["rc"])
        check(r,label)
        tx=commit_txid(r["err"].decode(errors="replace"))
        row.update(txid=tx,commit_both_peers=1)
        # Query first: exclude QSCC and other verification from observed denial.
        denial=both_auth(label+"-first-denial",sid,uid,False)
        for i in (1,2):
            row[f"org{i}_deny_query_ms"]=denial[i]["elapsed_ms"]
            row[f"org{i}_commit_to_denial_ms"]=round(elapsed(r["end_mono"],denial[i]["end_mono"]),3)
        last=max(x["end_mono"] for x in denial.values())
        row["both_commit_to_denial_ms"]=round(elapsed(r["end_mono"],last),3)
        row["both_invoke_to_denial_ms"]=round(elapsed(r["start_mono"],last),3)
        number,writes,ename,payload=committed_blocks(label,tx)
        expected={**before,"revoked":True}
        require(writes=={f"user~{sid}~{uid}":expected},"Unexpected revocation write set")
        require(ename=="UserRevoked" and payload=={"sid":sid,"userId":uid},"Unexpected revocation event")
        row.update(org1_block=number,org2_block=number,write_set_verified=1)
        require(both_get(label+"-post-user",["GetUser",sid,uid])==expected,"User state not revoked")
        row["post_user_state_verified"]=1
        both_auth(label+"-post-control",sid,sentinel,True)
        row["sentinel_allowed_both"]=1
        # Read-only simulations, signed by Org1 (authorized admin) on both peers.
        for i in (1,2):
            dup=query(label+f"-duplicate-org{i}",i,["RevokeUser",sid,uid],identity=1)
            require(dup["rc"]!=0 and b"User already revoked" in dup["err"],
                    "Duplicate-revocation boundary not verified on peer "+str(i))
        row["duplicate_revoke_rejected_both"]=1
        row["status"]="PASS"
        log(f"{label} {uid}: commit {row['commit_latency_ms']:.3f} ms; "
            f"both first denial {row['both_invoke_to_denial_ms']:.3f} ms; PASS")
        event("trial_verified",label=label,txid=tx,scenario=sid,user=uid)
    except BaseException as exc:
        row["status"]="FAIL"; row["error"]=str(exc)
        raise
    finally:
        dump_rows()

status="INCOMPLETE"
reason="Interrupted"
try:
    preflight()
    if shutil.which("vmstat"):
        vmfile=(OUT/"vmstat.txt").open("wb")
        vm=subprocess.Popen(["vmstat","-t","1"],stdout=vmfile,stderr=subprocess.STDOUT)
    log("D2 START: 3 independent scenarios; 30 measured revocations, 3 warm-up revocations")
    for repeat in (1,2,3):
        sid=f"D2r{repeat}_{RUNID}"
        manifest["scenarios"].append(sid)
        log(f"===== REPETITION {repeat}/3: {sid} =====")
        targets,sentinel=seed(repeat,sid)
        trial(repeat,sid,"warmup",1,targets[0],sentinel)
        for i,uid in enumerate(targets[1:],1):
            trial(repeat,sid,"measured",i,uid,sentinel)
        for uid in targets:
            both_auth(f"r{repeat}-final-denied-{uid}",sid,uid,False)
        both_auth(f"r{repeat}-final-control",sid,sentinel,True)
        if repeat<3:
            log("Cooldown 10 seconds")
            time.sleep(10)
    both_auth("final-old-scenario",OLD,"U_SRC4_0",True)
    require(len(rows)==33 and all(r["status"]=="PASS" for r in rows),"Incomplete sample set")
    require(len({r["txid"] for r in rows})==33,"Duplicate transaction ID")
    require(len({(r["scenario"],r["user_id"]) for r in rows})==33,"Duplicate user mutation")
    status="PASS"
    reason="All planned revocations, dual-peer denials, write sets and control probes verified"
    log("CAMPAIGN_VALIDATION=PASS")
except BaseException as exc:
    reason=f"{type(exc).__name__}: {exc}"
    log("STOP: "+reason)
finally:
    if vm:
        vm.terminate()
        try: vm.wait(timeout=5)
        except subprocess.TimeoutExpired: vm.kill(); vm.wait()
    if vmfile: vmfile.close()
    dump_rows()
    summaries()
    measured=[r for r in rows if r["phase"]=="measured"]
    manifest.update(status=status,reason=reason,finish=stamp(),measured_attempts=len(measured),
                    measured_verified=sum(r["status"]=="PASS" for r in measured))
    (OUT/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
    (OUT/"stop-reason.txt").write_text(status+"\n"+reason+"\n")
    log("FINAL_STATUS="+status+": "+reason)
    archive=OUT.with_name(OUT.name+"-results.tar.gz")
    with tarfile.open(archive,"w:gz") as f:
        f.add(OUT,arcname=OUT.name)
    print("RESULT_ARCHIVE="+str(archive),flush=True)
sys.exit(0 if status=="PASS" else 1)
PY
