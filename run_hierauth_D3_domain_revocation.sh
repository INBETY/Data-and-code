#!/usr/bin/env bash
# D3: domain revocation, inherited denial, and commit-confirmation latency.
# Only creates fresh D3 scenarios on the existing Fabric channel.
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


GROUPS={"SRC4":1,"SRC3":7,"SRC1":19}
PROBE="U_SRC4_0"
CONTROL="U_EX001_0"
REPEATS=3
MEASURED_PER_GROUP=3
EXPECTED_SOURCE_HASH="03c35a2301ad273751b06c95e9a5c487d36fa35dd1827cfea89c41a7e473f23a"

def path_to_root(domains, id):
    path=[]
    while id is not None:
        require(id in domains and id not in path, "Invalid domain topology")
        path.append(id)
        id=domains[id]["parentId"]
    require(path[-1]=="ROOT","Missing root")
    return path

def subtree(domains, root):
    return sorted(d for d in domains if root in path_to_root(domains,d))

def expected_reads(depth, revoked_depth=None):
    return depth+7 if revoked_depth is None else 4+depth-revoked_depth

def domain_auth_ok(obj, sid, depth, revoked_depth=None):
    allowed=revoked_depth is None
    require(obj.get("scenario")==sid and obj.get("phase")=="combined",
            "Wrong authorization scenario or phase")
    require(obj.get("allowed") is allowed and
            obj.get("reason")==("OK" if allowed else "REVOKED_DOMAIN_ON_PATH"),
            "Wrong authorization decision: "+str(obj))
    require(obj.get("stateReads")==expected_reads(depth,revoked_depth),
            "Unexpected state read count: "+str(obj))
    if allowed:
        require(obj.get("sourceDepth")==depth and obj.get("targetDepth")==1 and
                obj.get("nearestCommonParent")=="ROOT","Wrong baseline authorization path")

def d3_self_test():
    # Synthetic reproduction of the deployed 32-domain, depth-4 topology.
    d={"ROOT":{"parentId":None,"depth":0},"TARGET":{"parentId":"ROOT","depth":1}}
    for i in range(1,5):
        d[f"SRC{i}"]={"parentId":"ROOT" if i==1 else f"SRC{i-1}","depth":i}
    parents=["ROOT","TARGET","SRC1","SRC2","SRC3"]
    for i in range(1,27):
        p=parents[(i-1)%5]
        d[f"EX{i:03d}"]={"parentId":p,"depth":d[p]["depth"]+1}
    assert len(d)==32
    assert all(len(subtree(d,root))==n for root,n in GROUPS.items())
    assert all("SRC4" in subtree(d,root) and "EX001" not in subtree(d,root) for root in GROUPS)
    assert [expected_reads(4,d[x]["depth"]) for x in GROUPS]==[4,5,7]
    assert expected_reads(4)==11 and expected_reads(1)==8
    domain_auth_ok({"scenario":"D3test","phase":"combined","allowed":False,
                    "reason":"REVOKED_DOMAIN_ON_PATH","stateReads":5},"D3test",4,3)
    assert json.loads(args_json("RevokeDomain","D3test","SRC3"))["Args"]==["RevokeDomain","D3test","SRC3"]
    assert len(GROUPS)*REPEATS*MEASURED_PER_GROUP==27
    print("D3_SELF_TEST=PASS",flush=True)

self_test()
d3_self_test()
if sys.argv[1:]==["--self-test"]:
    sys.exit(0)
require(not sys.argv[1:],"Usage: bash run_hierauth_D3_domain_revocation.sh [--self-test]")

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
OUT=Path(tempfile.mkdtemp(prefix="hierauth-D3-"+datetime.now().strftime("%Y%m%d_%H%M%S")+"-",dir=str(HOME)))
for folder in ("logs","blocks"):
    (OUT/folder).mkdir()
RUNID=uuid.uuid4().hex[:10]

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



FIELDS=["repeat","phase","sample","scenario","revoked_domain","revoked_depth",
        "affected_domains","descendant_domains","affected_users","direct_users","descendant_users",
        "probe_user","control_user","started_at","finished_at","invoke_rc","txid",
        "commit_latency_ms","commit_both_peers","org1_deny_query_ms","org2_deny_query_ms",
        "org1_commit_to_denial_ms","org2_commit_to_denial_ms","both_commit_to_denial_ms",
        "both_invoke_to_denial_ms","probe_denial_state_reads","block_number",
        "write_set_verified","domain_state_verified","descendant_state_unchanged",
        "affected_users_verified_both","direct_users_verified_both","descendant_users_verified_both",
        "control_allowed_both","duplicate_revoke_rejected_both","root_guard_rejected_both",
        "status","error"]
rows=[]
vm=None
vmfile=None
manifest={"experiment":"D3","script_revision":"v1","channel":"mychannel","chaincode":"hierauth",
          "domains":32,"depth":4,"users_per_domain":2,"repetitions":REPEATS,
          "groups":GROUPS,"warmup_per_group_per_repeat":1,
          "measured_per_group_per_repeat":MEASURED_PER_GROUP,"planned_measured":27,
          "planned_warmup":9,"fresh_scenario_per_operation":True,
          "probe_user":PROBE,"control_user":CONTROL,"cooldown_seconds":10,
          "peers":list(ADDRESS.values()),"scenarios":[],"start":stamp(),"status":"INCOMPLETE",
          "measurement":"RevokeDomain CLI launch to exit after VALID at both peers; immediate concurrent first-denial queries for the fixed depth-four probe U_SRC4_0.",
          "exclusions":"scenario initialization, warmup, full-subtree verification, control checks, QSCC verification, duplicate and root rejection simulations",
          "scope":"One domain record is updated; descendant denial is enforced via ancestry checks. No descendant records are explicitly revoked, no cryptographic keys are destroyed, and no subtree reparenting is performed."}

def dump_rows():
    with (OUT/"samples.csv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=FIELDS)
        w.writeheader(); w.writerows(rows)

def summaries():
    metrics=["commit_latency_ms","both_commit_to_denial_ms","both_invoke_to_denial_ms",
             "org1_deny_query_ms","org2_deny_query_ms"]
    fields=["repeat","revoked_domain","affected_domains","planned","attempted",
            "verified","verified_rate_pct","metric","mean_ms","median_ms",
            "p95_ms","p99_ms","min_ms","max_ms","sample_sd_ms"]
    for filename,groups in [("summary.csv",["ALL"]),("per_repeat.csv",list(range(1,REPEATS+1)))]:
        with (OUT/filename).open("w",newline="",encoding="utf-8") as f:
            w=csv.DictWriter(f,fieldnames=fields); w.writeheader()
            for rep in groups:
                for root,n in GROUPS.items():
                    rr=[r for r in rows if r["phase"]=="measured" and r["revoked_domain"]==root
                        and (rep=="ALL" or r["repeat"]==rep)]
                    good=[r for r in rr if r["status"]=="PASS"]
                    for metric in metrics:
                        v=[float(r[metric]) for r in good]
                        record={"repeat":rep,"revoked_domain":root,"affected_domains":n,
                                "planned":MEASURED_PER_GROUP*(REPEATS if rep=="ALL" else 1),
                                "attempted":len(rr),"verified":len(good),
                                "verified_rate_pct":round(100*len(good)/len(rr),3) if rr else "",
                                "metric":metric}
                        if v:
                            record.update({k:round(x,3) for k,x in {
                                "mean_ms":statistics.mean(v),"median_ms":statistics.median(v),
                                "p95_ms":quantile(v,.95),"p99_ms":quantile(v,.99),
                                "min_ms":min(v),"max_ms":max(v)}.items()})
                            if len(v)>1:
                                record["sample_sd_ms"]=round(statistics.stdev(v),3)
                        w.writerow(record)

def d3_auth(label, org, sid, uid, depth, revoked_depth=None):
    obj,res=json_query(label,org,["EvaluateAuthorizationState",sid,uid,"TARGET",
                                 "CS_TARGET","DATA_TARGET","ROOT",'["A","B"]',"0","4102444800"])
    domain_auth_ok(obj,sid,depth,revoked_depth)
    return res

def d3_both(label,sid,uid,depth,revoked_depth=None):
    with ThreadPoolExecutor(max_workers=2) as pool:
        fs={i:pool.submit(d3_auth,f"{label}-org{i}",i,sid,uid,depth,revoked_depth) for i in (1,2)}
        return {i:fs[i].result() for i in (1,2)}

def seed(label,sid,root):
    r=check(invoke(label+"-seed",["InitScenario",sid,"32","4"]),label+"-seed")
    tx=commit_txid(r["err"].decode(errors="replace"))
    number,writes,ename,payload=committed_blocks(label+"-seed",tx)
    require(ename=="ScenarioInitialized" and payload=={"sid":sid,"count":32,"depth":4,"seededUsers":64},
            "Unexpected seed event")
    meta=both_get(label+"-seed-meta",["GetScenario",sid])
    require(meta==writes.get(f"scenario~{sid}~META"),"Seed metadata differs from ledger writes")
    require(meta["domainCount"]==32 and meta["maxDepth"]==4 and meta["usersPerDomain"]==2,
            "Incorrect scenario scale")
    require(len(meta["domainIds"])==32 and len(set(meta["domainIds"]))==32,"Wrong domain IDs")
    domains={id:writes[f"domain~{sid}~{id}"] for id in meta["domainIds"]}
    require(all(d["id"]==id and d["revoked"] is False for id,d in domains.items()),
            "Seed has invalid domain state")
    require(all(len(path_to_root(domains,id))==d["depth"]+1 for id,d in domains.items()),
            "Wrong depth in seed")
    users={}
    for id in domains:
        require(len(meta["usersByDomain"][id])==2,"Wrong users per domain")
        for uid in meta["usersByDomain"][id]:
            u=writes[f"user~{sid}~{uid}"]
            require(uid not in users and u["id"]==uid and u["homeDomain"]==id and
                    u["revoked"] is False and u["needsRekey"] is False,"Invalid seed user")
            users[uid]=u
    require(len(users)==64,"Wrong user count")
    affected=subtree(domains,root)
    require(len(affected)==GROUPS[root],"Unexpected affected subtree size")
    affected_users=sorted(uid for uid,u in users.items() if u["homeDomain"] in affected)
    require(len(affected_users)==2*len(affected) and PROBE in affected_users and
            CONTROL not in affected_users,"Invalid affected/control sample plan")
    require("TARGET" not in affected and "ROOT" not in affected and
            domains[users[PROBE]["homeDomain"]]["depth"]==4 and
            domains[users[CONTROL]["homeDomain"]]["depth"]==1,"Invalid fixed paths")
    event("scenario_initialized",label=label,scenario=sid,txid=tx,block=number,
          revoked_domain=root,affected_domains=affected,affected_users=affected_users)
    return domains,users,affected,affected_users

def trial(rep,root,phase,sample):
    label=f"r{rep}-{root}-{phase}-{sample:02d}"
    sid=f"D3r{rep}_{root}_{phase[0]}{sample}_{RUNID}"
    row={k:"" for k in FIELDS}
    row.update(repeat=rep,phase=phase,sample=sample,scenario=sid,revoked_domain=root,
               affected_domains=GROUPS[root],descendant_domains=GROUPS[root]-1,
               affected_users=2*GROUPS[root],direct_users=2,descendant_users=2*(GROUPS[root]-1),
               probe_user=PROBE,control_user=CONTROL,status="INCOMPLETE")
    rows.append(row)
    manifest["scenarios"].append(sid)
    try:
        domains,users,affected,affected_users=seed(label,sid,root)
        before=domains[root]
        depth=before["depth"]
        row["revoked_depth"]=depth
        def user_depth(uid):
            return domains[users[uid]["homeDomain"]]["depth"]
        require(both_get(label+"-pre-domain",["GetDomain",sid,root])==before,
                "Pre-revocation domain mismatch")
        # Verify each affected user can actually access before the mutation.
        for uid in affected_users:
            d3_both(label+"-pre-"+uid,sid,uid,user_depth(uid))
        d3_both(label+"-pre-control",sid,CONTROL,user_depth(CONTROL))
        event("invoke_start",label=label,scenario=sid,revoked_domain=root)
        r=invoke(label,["RevokeDomain",sid,root])
        row.update(started_at=r["started"],finished_at=r["finished"],
                   commit_latency_ms=r["elapsed_ms"],invoke_rc=r["rc"])
        check(r,label)
        tx=commit_txid(r["err"].decode(errors="replace"))
        row.update(txid=tx,commit_both_peers=1)
        # Immediately query the same depth-four probe on both peers.
        # Full-subtree verification is deliberately excluded from these times.
        deny=d3_both(label+"-first-denial",sid,PROBE,4,depth)
        for i in (1,2):
            row[f"org{i}_deny_query_ms"]=deny[i]["elapsed_ms"]
            row[f"org{i}_commit_to_denial_ms"]=round(elapsed(r["end_mono"],deny[i]["end_mono"]),3)
        last=max(x["end_mono"] for x in deny.values())
        row.update(both_commit_to_denial_ms=round(elapsed(r["end_mono"],last),3),
                   both_invoke_to_denial_ms=round(elapsed(r["start_mono"],last),3),
                   probe_denial_state_reads=expected_reads(4,depth))
        number,writes,ename,payload=committed_blocks(label,tx)
        expected={**before,"revoked":True}
        require(writes=={f"domain~{sid}~{root}":expected},"Expected exactly one changed domain record")
        require(ename=="DomainRevoked" and payload=={"sid":sid,"domainId":root},
                "Wrong domain revocation event")
        row.update(block_number=number,write_set_verified=1)
        require(both_get(label+"-post-domain",["GetDomain",sid,root])==expected,"Post-domain state mismatch")
        row["domain_state_verified"]=1
        # Explicitly distinguish inherited denial from materialized child revocation.
        for id in affected:
            if id!=root:
                require(both_get(label+"-post-desc-"+id,["GetDomain",sid,id])==domains[id],
                        "Descendant record unexpectedly changed")
        row["descendant_state_unchanged"]=1
        require(both_get(label+"-post-probe-user",["GetUser",sid,PROBE])==users[PROBE],
                "Probe user record unexpectedly changed")
        direct=0
        descendant=0
        for uid in affected_users:
            if uid!=PROBE:
                d3_both(label+"-post-denied-"+uid,sid,uid,user_depth(uid),depth)
            if users[uid]["homeDomain"]==root:
                direct+=1
            else:
                descendant+=1
        require(direct==2 and descendant==2*(len(affected)-1),"Wrong direct/descendant count")
        row.update(affected_users_verified_both=direct+descendant,
                   direct_users_verified_both=direct,descendant_users_verified_both=descendant)
        d3_both(label+"-post-control",sid,CONTROL,user_depth(CONTROL))
        row["control_allowed_both"]=1
        for i in (1,2):
            dup=query(label+f"-duplicate-org{i}",i,["RevokeDomain",sid,root],identity=1)
            require(dup["rc"]!=0 and b"Domain already revoked" in dup["err"],
                    "Duplicate revocation boundary not verified")
            guard=query(label+f"-root-guard-org{i}",i,["RevokeDomain",sid,"ROOT"],identity=1)
            require(guard["rc"]!=0 and b"Root domain cannot be revoked" in guard["err"],
                    "Root revocation guard not verified")
        row.update(duplicate_revoke_rejected_both=1,root_guard_rejected_both=1,status="PASS")
        event("trial_verified",label=label,scenario=sid,txid=tx,
              affected_domains=len(affected),affected_users=len(affected_users))
        log(f"{label}: {len(affected)} affected domains, {len(affected_users)} users; "
            f"commit {row['commit_latency_ms']:.3f} ms; first dual-peer denial "
            f"{row['both_invoke_to_denial_ms']:.3f} ms; PASS")
    except BaseException as exc:
        row["status"]="FAIL"; row["error"]=str(exc)
        raise
    finally:
        dump_rows()

status="INCOMPLETE"
reason="Interrupted"
try:
    preflight()
    if "local_chaincode_sha256" in manifest:
        require(manifest["local_chaincode_sha256"]==EXPECTED_SOURCE_HASH,
                "Local chaincode differs from the D2 source; inspect before proceeding")
    if shutil.which("vmstat"):
        vmfile=(OUT/"vmstat.txt").open("wb")
        vm=subprocess.Popen(["vmstat","-t","1"],stdout=vmfile,stderr=subprocess.STDOUT)
    log("D3 START: 27 measured and 9 warm-up revocations; fresh scenario per transaction")
    for rep in range(1,REPEATS+1):
        # Rotate the order to balance group position across the three repetitions.
        roots=list(GROUPS)
        roots=roots[rep-1:]+roots[:rep-1]
        log(f"===== REPETITION {rep}/{REPEATS}: group order {roots} =====")
        for root in roots:
            log(f"GROUP {root}: {GROUPS[root]} affected domains")
            trial(rep,root,"warmup",1)
            for sample in range(1,MEASURED_PER_GROUP+1):
                trial(rep,root,"measured",sample)
        if rep<REPEATS:
            log("Cooldown 10 seconds")
            time.sleep(10)
    both_auth("final-old-scenario",OLD,"U_SRC4_0",True)
    require(len(rows)==36 and all(r["status"]=="PASS" for r in rows),"Incomplete campaign")
    require(len({r["txid"] for r in rows})==36 and len({r["scenario"] for r in rows})==36,
            "Repeated transaction or scenario")
    require(all(sum(r["phase"]=="measured" and r["revoked_domain"]==root for r in rows)==9 for root in GROUPS),
            "Unbalanced group sample count")
    status="PASS"
    reason="All planned domain revocations, descendant authorization denials, write sets and unaffected controls verified"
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
