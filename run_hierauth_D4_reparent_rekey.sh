#!/usr/bin/env bash
# D4: domain reparenting and per-user key-state acknowledgement.
# Only creates fresh D4 scenarios; no cryptographic key generation or distribution.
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
    event = ext.get("events")
    if event:
        require(isinstance(event,dict), "Unexpected event encoding")
        if event.get("event_name"):
            require(event["tx_id"]==txid and event["chaincode_id"]=="hierauth",
                    "Wrong chaincode event origin")
            ename,payload=event["event_name"],decode64(event["payload"])
        else:
            require(not event.get("payload"),"Unnamed event with payload")
            ename,payload=None,None
    else:
        ename,payload=None,None
    return str(block["header"]["number"]), {w["key"]:decode64(w["value"]) for w in writes}, ename,payload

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



# GROUPS includes revoked root; MOVED excludes it.
GROUPS={"SRC3":7,"SRC2":13,"SRC1":19}
MOVED={root:n-1 for root,n in GROUPS.items()}
PROBE="U_SRC4_0"
PENDING_CONTROL="U_SRC4_1"
CONTROL="U_EX001_0"
REPEATS=3
MEASURED_PER_GROUP=3
EXPECTED_SOURCE_HASH="03c35a2301ad273751b06c95e9a5c487d36fa35dd1827cfea89c41a7e473f23a"

def plan(sid,root,domains,users):
    require(root!="ROOT" and not domains[root]["revoked"],"Invalid revoked root")
    new_parent=domains[root]["parentId"]
    require(new_parent is not None and not domains[new_parent]["revoked"],"Invalid new parent")
    moved=[d for d in subtree(domains,root) if d!=root]
    require(len(moved)==MOVED[root],"Unexpected moved-domain count")
    revised={}
    for d in moved:
        original=domains[d]
        revised[d]={**original,
            "parentId":new_parent if original["parentId"]==root else original["parentId"],
            "depth":original["depth"]-1,
            "parameterVersion":original["parameterVersion"]+1,
            "needsPublish":True}
    updated={**domains,**revised,root:{**domains[root],"revoked":True}}
    for d in moved:
        path=path_to_root(updated,d)
        require(root not in path and len(path)==updated[d]["depth"]+1,"Invalid predicted path")
        parent=updated[updated[d]["parentId"]]
        require(set(updated[d]["whitelist"]).issubset(parent["whitelist"]) and
                updated[d]["depth"]<=parent["maxDelegationLevel"] and
                updated[d]["maxDelegationLevel"]<=parent["maxDelegationLevel"],
                "Invalid delegation prediction")
    flagged={u:{**x,"needsRekey":True} for u,x in users.items()
             if x["homeDomain"] in moved and not x["revoked"]}
    direct=sorted(u for u,x in users.items() if x["homeDomain"]==root)
    require(len(flagged)==2*len(moved) and len(direct)==2 and
            PROBE in flagged and PENDING_CONTROL in flagged and CONTROL not in flagged,
            "Incorrect user partition")
    expected={f"domain~{sid}~{root}":updated[root]}
    expected.update({f"domain~{sid}~{d}":x for d,x in revised.items()})
    expected.update({f"user~{sid}~{u}":x for u,x in flagged.items()})
    return updated,flagged,direct,expected,new_parent

def decision(obj,sid,depth,reason):
    reads={"OK":depth+7,"USER_KEY_STATE_PENDING_REFRESH":depth+5,
           "REVOKED_DOMAIN_ON_PATH":4}[reason]
    require(obj.get("scenario")==sid and obj.get("phase")=="combined" and
            obj.get("allowed") is (reason=="OK") and obj.get("reason")==reason and
            obj.get("stateReads")==reads,"Unexpected authorization decision: "+str(obj))
    if reason=="OK":
        require(obj.get("sourceDepth")==depth and obj.get("targetDepth")==1 and
                obj.get("nearestCommonParent")=="ROOT","Unexpected allowed path")

def d4_self_test():
    domains={}
    def add(id,parent,depth,attrs):
        domains[id]={"id":id,"parentId":parent,"depth":depth,
                     "whitelist":attrs,"maxDelegationLevel":4,"revoked":False,
                     "parameterVersion":1,"needsPublish":False}
    add("ROOT",None,0,["A","B","C","D"]);add("TARGET","ROOT",1,["A","B","C"])
    for i in range(1,5):
        add(f"SRC{i}","ROOT" if i==1 else f"SRC{i-1}",i,["A","B","C"])
    parents=["ROOT","TARGET","SRC1","SRC2","SRC3"]
    for i in range(1,27):
        parent=parents[(i-1)%5]
        add(f"EX{i:03d}",parent,domains[parent]["depth"]+1,["A","B"])
    users={f"U_{d}_{i}":{"id":f"U_{d}_{i}","homeDomain":d,"attributes":["A","B"],
                        "revoked":False,"needsRekey":False,"keyStateVersion":1}
           for d in domains for i in range(2)}
    for root,n in MOVED.items():
        updated,flagged,direct,expected,parent=plan("D4test",root,domains,users)
        assert len(expected)==1+3*n and len(flagged)==2*n and len(direct)==2
        assert updated["SRC4"]["depth"]==3 and updated["SRC4"]["parameterVersion"]==2
        assert updated[root]["revoked"] and not updated["SRC4"]["revoked"]
        assert flagged[PROBE]["needsRekey"]
    for depth,reason,reads in [(3,"USER_KEY_STATE_PENDING_REFRESH",8),(3,"OK",10),
                               (1,"REVOKED_DOMAIN_ON_PATH",4)]:
        decision({"scenario":"D4test","phase":"combined","allowed":reason=="OK","reason":reason,
                  "stateReads":reads,"sourceDepth":depth,"targetDepth":1,
                  "nearestCommonParent":"ROOT"},"D4test",depth,reason)
    # ReissueUserKeyState has no event; test the event-free committed transaction parser.
    tx="b"*64
    user={**users[PROBE],"keyStateVersion":2}
    ext={"chaincode_id":{"name":"hierauth"},"response":{"status":200},
         "results":{"ns_rwset":[{"namespace":"hierauth","rwset":{"writes":[
             {"key":"user~D4test~"+PROBE,"is_delete":False,
              "value":base64.b64encode(json.dumps(user).encode()).decode()}]}}]}}
    block={"header":{"number":"1"},"metadata":{"metadata":["","","AA=="]},
           "data":{"data":[{"payload":{"header":{"channel_header":{"tx_id":tx,"channel_id":"mychannel"}},
                         "data":{"actions":[{"payload":{"action":{"proposal_response_payload":{"extension":ext}}}}]}}}]}}
    for event in (None,{},{"event_name":"","payload":"","tx_id":"","chaincode_id":""}):
        ext["events"]=event
        assert block_tx(block,tx)==("1",{"user~D4test~"+PROBE:user},None,None)
    assert json.loads(args_json("RevokeAndReparent","D4test","SRC3"))["Args"]==["RevokeAndReparent","D4test","SRC3"]
    assert json.loads(args_json("ReissueUserKeyState","D4test",PROBE))["Args"]==["ReissueUserKeyState","D4test",PROBE]
    print("D4_SELF_TEST=PASS",flush=True)

self_test()
d4_self_test()
if sys.argv[1:]==["--self-test"]:
    sys.exit(0)
require(not sys.argv[1:],"Usage: bash run_hierauth_D4_reparent_rekey.sh [--self-test]")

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
OUT=Path(tempfile.mkdtemp(prefix="hierauth-D4-"+datetime.now().strftime("%Y%m%d_%H%M%S")+"-",dir=str(HOME)))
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



FIELDS=["repeat","phase","sample","scenario","revoked_domain","new_parent","moved_domains",
        "flagged_users","direct_revoked_domain_users","reparent_started_at","reparent_finished_at",
        "reparent_txid","reparent_commit_ms","reparent_block","reparent_read_keys","reparent_write_keys",
        "reparent_postcommit_pending_ms","reparent_end_to_end_pending_ms","reparent_write_set_verified",
        "moved_domain_states_verified","pending_users_verified_both","direct_denials_verified_both",
        "control_allowed_after_reparent","rekey_user","rekey_started_at","rekey_finished_at","rekey_txid",
        "rekey_commit_ms","rekey_block","rekey_read_keys","rekey_write_keys",
        "rekey_postcommit_allowed_ms","rekey_end_to_end_allowed_ms","rekey_write_set_verified",
        "rekey_user_state_verified","rekey_authorization_restored_both","other_user_still_pending_both",
        "revoked_domain_still_denied_both","control_allowed_after_rekey",
        "publish_marker_still_set","duplicate_reparent_rejected_both","root_guard_rejected_both",
        "duplicate_rekey_rejected_both","status","error"]
rows=[]
vm=None
vmfile=None
manifest={"experiment":"D4","script_revision":"v1","channel":"mychannel","chaincode":"hierauth",
          "domains":32,"depth":4,"users_per_domain":2,"repetitions":REPEATS,"moved_domains":MOVED,
          "warmup_per_group_per_repeat":1,"measured_per_group_per_repeat":MEASURED_PER_GROUP,
          "planned_measured_pairs":27,"planned_warmup_pairs":9,"fresh_scenario_per_pair":True,
          "fixed_probe":PROBE,"still_pending_control":PENDING_CONTROL,"unaffected_control":CONTROL,
          "peers":list(ADDRESS.values()),"scenarios":[],"start":stamp(),"status":"INCOMPLETE",
          "measurement":"RevokeAndReparent and ReissueUserKeyState measured separately: CLI launch to exit after VALID on both peers; immediate parallel authorization queries on the same depth-four (then depth-three) user.",
          "exclusions":"scenario setup, warmup, full affected-subtree verification, QSCC, post-state and boundary checks",
          "scope":"Ledger topology updates and per-user key-state acknowledgement only; no ABE redistribution, certificate verification, parameter publication, or cryptographic key generation. Exactly one moved user acknowledged per scenario; other moved users remain pending."}

def dump_rows():
    with (OUT/"samples.csv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(rows)

def summaries():
    metrics=["reparent_commit_ms","reparent_postcommit_pending_ms","reparent_end_to_end_pending_ms",
             "rekey_commit_ms","rekey_postcommit_allowed_ms","rekey_end_to_end_allowed_ms"]
    fields=["repeat","revoked_domain","moved_domains","flagged_users","planned","attempted","verified",
            "metric","mean_ms","median_ms","p95_ms","p99_ms","min_ms","max_ms","sample_sd_ms"]
    for name,groups in [("summary.csv",["ALL"]),("per_repeat.csv",list(range(1,REPEATS+1)))]:
        with (OUT/name).open("w",newline="",encoding="utf-8") as f:
            writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader()
            for rep in groups:
                for root,n in MOVED.items():
                    rr=[r for r in rows if r["phase"]=="measured" and r["revoked_domain"]==root
                        and (rep=="ALL" or r["repeat"]==rep)]
                    good=[r for r in rr if r["status"]=="PASS"]
                    for metric in metrics:
                        v=[float(r[metric]) for r in good]
                        d={"repeat":rep,"revoked_domain":root,"moved_domains":n,"flagged_users":2*n,
                           "planned":MEASURED_PER_GROUP*(REPEATS if rep=="ALL" else 1),
                           "attempted":len(rr),"verified":len(good),"metric":metric}
                        if v:
                            d.update({k:round(x,3) for k,x in {"mean_ms":statistics.mean(v),
                               "median_ms":statistics.median(v),"p95_ms":quantile(v,.95),
                               "p99_ms":quantile(v,.99),"min_ms":min(v),"max_ms":max(v)}.items()})
                            if len(v)>1:d["sample_sd_ms"]=round(statistics.stdev(v),3)
                        writer.writerow(d)

def d4_auth(label,org,sid,uid,depth,reason):
    obj,r=json_query(label,org,["EvaluateAuthorizationState",sid,uid,"TARGET",
                               "CS_TARGET","DATA_TARGET","ROOT",'["A","B"]',"0","4102444800"])
    decision(obj,sid,depth,reason)
    return r

def both_decision(label,sid,uid,depth,reason="OK"):
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures={i:pool.submit(d4_auth,f"{label}-org{i}",i,sid,uid,depth,reason) for i in (1,2)}
        return {i:futures[i].result() for i in (1,2)}

def read_keys(label,tx):
    block=json.loads((OUT/"blocks"/(label+"-org1.json")).read_text())
    envelope=next(e for e in block["data"]["data"]
                  if e["payload"]["header"]["channel_header"]["tx_id"]==tx)
    ext=envelope["payload"]["data"]["actions"][0]["payload"]["action"]["proposal_response_payload"]["extension"]
    rw=next(n["rwset"] for n in ext["results"]["ns_rwset"] if n["namespace"]=="hierauth")
    keys=[x["key"] for x in rw.get("reads",[])]
    require(len(set(keys))==len(keys),"Duplicate read key")
    return set(keys)

def boundary(label,fn,args,text):
    for i in (1,2):
        r=query(label+f"-org{i}",i,[fn,*args],identity=1)
        require(r["rc"]!=0 and text in r["err"],"Boundary check failed: "+label)

def trial(rep,root,phase,sample):
    label=f"r{rep}-{root}-{phase}-{sample:02d}"
    sid=f"D4r{rep}_{root}_{phase[0]}{sample}_{RUNID}"
    row={k:"" for k in FIELDS}
    row.update(repeat=rep,phase=phase,sample=sample,scenario=sid,revoked_domain=root,
               moved_domains=MOVED[root],flagged_users=2*MOVED[root],
               direct_revoked_domain_users=2,rekey_user=PROBE,status="INCOMPLETE")
    rows.append(row);manifest["scenarios"].append(sid)
    try:
        domains,users,affected,affected_users=seed(label,sid,root)
        updated,flagged,direct,expected,new_parent=plan(sid,root,domains,users)
        row["new_parent"]=new_parent
        def depth(uid,after=False):
            return (updated if after else domains)[users[uid]["homeDomain"]]["depth"]
        for uid in affected_users:
            both_decision(label+"-pre-"+uid,sid,uid,depth(uid))
        both_decision(label+"-pre-control",sid,CONTROL,depth(CONTROL))
        require(both_get(label+"-pre-probe-state",["GetUser",sid,PROBE])==users[PROBE],
                "Baseline probe state mismatch")

        # D4a: measure reparenting and immediate observed pending denial.
        a=label+"-reparent"
        event("reparent_start",scenario=sid,revoked_domain=root)
        r=invoke(a,["RevokeAndReparent",sid,root])
        row.update(reparent_started_at=r["started"],reparent_finished_at=r["finished"],
                   reparent_commit_ms=r["elapsed_ms"])
        check(r,a)
        tx=commit_txid(r["err"].decode(errors="replace"));row["reparent_txid"]=tx
        pending=both_decision(a+"-first-pending",sid,PROBE,3,"USER_KEY_STATE_PENDING_REFRESH")
        end=max(x["end_mono"] for x in pending.values())
        row.update(reparent_postcommit_pending_ms=round(elapsed(r["end_mono"],end),3),
                   reparent_end_to_end_pending_ms=round(elapsed(r["start_mono"],end),3))
        number,writes,ename,payload=committed_blocks(a,tx)
        require(writes==expected,"Reparent write-set mismatch")
        require(ename=="DomainReparented" and payload=={"sid":sid,"domainId":root,
                "movedDomains":len(flagged)//2,"usersFlagged":len(flagged)},"Reparent event mismatch")
        expected_reads={f"scenario~{sid}~META"}|{f"domain~{sid}~{d}" for d in domains}|{
                        f"user~{sid}~{u}" for u in flagged}
        require(read_keys(a,tx)==expected_reads,"Unexpected reparent read set")
        row.update(reparent_block=number,reparent_read_keys=len(expected_reads),
                   reparent_write_keys=len(writes),reparent_write_set_verified=1)
        for d in affected:
            require(both_get(a+"-domain-"+d,["GetDomain",sid,d])==updated[d],
                    "Post-reparent domain state mismatch: "+d)
        row["moved_domain_states_verified"]=MOVED[root]
        for uid in sorted(flagged):
            require(both_get(a+"-user-"+uid,["GetUser",sid,uid])==flagged[uid],
                    "Flagged user state mismatch: "+uid)
            if uid!=PROBE:
                both_decision(a+"-pending-"+uid,sid,uid,depth(uid,True),
                              "USER_KEY_STATE_PENDING_REFRESH")
        row["pending_users_verified_both"]=len(flagged)
        for uid in direct:
            require(both_get(a+"-direct-user-"+uid,["GetUser",sid,uid])==users[uid],
                    "Revoked-domain user's record unexpectedly changed")
            both_decision(a+"-direct-denied-"+uid,sid,uid,depth(uid),"REVOKED_DOMAIN_ON_PATH")
        row["direct_denials_verified_both"]=len(direct)
        both_decision(a+"-control",sid,CONTROL,depth(CONTROL))
        row["control_allowed_after_reparent"]=1
        boundary(a+"-duplicate","RevokeAndReparent",[sid,root],b"Unknown or revoked domain")
        boundary(a+"-root-guard","RevokeAndReparent",[sid,"ROOT"],b"Cannot revoke root")
        row.update(duplicate_reparent_rejected_both=1,root_guard_rejected_both=1)

        # D4b: one moved user, not bulk redistribution.
        b=label+"-reissue"
        event("reissue_start",scenario=sid,user=PROBE)
        q=invoke(b,["ReissueUserKeyState",sid,PROBE])
        row.update(rekey_started_at=q["started"],rekey_finished_at=q["finished"],
                   rekey_commit_ms=q["elapsed_ms"])
        check(q,b)
        tx2=commit_txid(q["err"].decode(errors="replace"));row["rekey_txid"]=tx2
        allowed=both_decision(b+"-first-allowed",sid,PROBE,3)
        end=max(x["end_mono"] for x in allowed.values())
        row.update(rekey_postcommit_allowed_ms=round(elapsed(q["end_mono"],end),3),
                   rekey_end_to_end_allowed_ms=round(elapsed(q["start_mono"],end),3),
                   rekey_authorization_restored_both=1)
        number,writes,ename,payload=committed_blocks(b,tx2)
        user={**flagged[PROBE],"needsRekey":False,
              "keyStateVersion":flagged[PROBE]["keyStateVersion"]+1}
        require(writes=={f"user~{sid}~{PROBE}":user},"Wrong reissue write set")
        require(ename is None and payload is None,"Unexpected event for ReissueUserKeyState")
        expected_reads={f"user~{sid}~{PROBE}",f"domain~{sid}~{user['homeDomain']}"}
        require(read_keys(b,tx2)==expected_reads,"Unexpected reissue read set")
        row.update(rekey_block=number,rekey_read_keys=len(expected_reads),
                   rekey_write_keys=len(writes),rekey_write_set_verified=1)
        require(both_get(b+"-user",["GetUser",sid,PROBE])==user,"Wrong acknowledged user state")
        row["rekey_user_state_verified"]=1
        both_decision(b+"-other-pending",sid,PENDING_CONTROL,3,"USER_KEY_STATE_PENDING_REFRESH")
        row["other_user_still_pending_both"]=1
        for uid in direct:
            both_decision(b+"-direct-denied-"+uid,sid,uid,depth(uid),"REVOKED_DOMAIN_ON_PATH")
        row["revoked_domain_still_denied_both"]=1
        both_decision(b+"-control",sid,CONTROL,depth(CONTROL))
        row["control_allowed_after_rekey"]=1
        require(both_get(b+"-probe-domain",["GetDomain",sid,user["homeDomain"]])==
                updated[user["homeDomain"]],"Reissue unexpectedly modified domain")
        require(updated[user["homeDomain"]]["needsPublish"] is True,"Missing publication marker")
        row["publish_marker_still_set"]=1
        boundary(b+"-duplicate","ReissueUserKeyState",[sid,PROBE],b"No refresh pending")
        row.update(duplicate_rekey_rejected_both=1,status="PASS")
        event("trial_verified",scenario=sid,reparent_txid=tx,rekey_txid=tx2)
        log(f"{label}: moved {MOVED[root]}, flagged {len(flagged)}; "
            f"reparent {row['reparent_commit_ms']:.3f} ms; "
            f"one user-state acknowledgement {row['rekey_commit_ms']:.3f} ms; PASS")
    except BaseException as exc:
        row["status"]="FAIL";row["error"]=str(exc);raise
    finally:
        dump_rows()

status="INCOMPLETE"
reason="Interrupted"
try:
    preflight()
    if "local_chaincode_sha256" in manifest:
        require(manifest["local_chaincode_sha256"]==EXPECTED_SOURCE_HASH,
                "Local chaincode source differs from D3; inspect before proceeding")
    if shutil.which("vmstat"):
        vmfile=(OUT/"vmstat.txt").open("wb")
        vm=subprocess.Popen(["vmstat","-t","1"],stdout=vmfile,stderr=subprocess.STDOUT)
    log("D4 START: 27 measured and 9 warm-up pairs; each pair reparent + one user-state acknowledgement")
    for rep in range(1,REPEATS+1):
        roots=list(MOVED);roots=roots[rep-1:]+roots[:rep-1]
        log(f"===== REPETITION {rep}/{REPEATS}: {roots} =====")
        for root in roots:
            trial(rep,root,"warmup",1)
            for sample in range(1,MEASURED_PER_GROUP+1):
                trial(rep,root,"measured",sample)
        if rep<REPEATS:
            log("Cooldown 10 seconds");time.sleep(10)
    both_auth("final-old-scenario",OLD,"U_SRC4_0",True)
    require(len(rows)==36 and all(r["status"]=="PASS" for r in rows),"Incomplete campaign")
    require(len({r["scenario"] for r in rows})==36 and
            len({r[k] for r in rows for k in ("reparent_txid","rekey_txid")})==72,
            "Duplicate scenario or transaction ID")
    require(all(sum(r["phase"]=="measured" and r["revoked_domain"]==root for r in rows)==9
                for root in MOVED),"Unbalanced groups")
    status="PASS";reason="All planned reparent and single-user key-state acknowledgement pairs verified"
    log("CAMPAIGN_VALIDATION=PASS")
except BaseException as exc:
    reason=f"{type(exc).__name__}: {exc}";log("STOP: "+reason)
finally:
    if vm:
        vm.terminate()
        try:vm.wait(timeout=5)
        except subprocess.TimeoutExpired:vm.kill();vm.wait()
    if vmfile:vmfile.close()
    dump_rows();summaries()
    measured=[r for r in rows if r["phase"]=="measured"]
    manifest.update(status=status,reason=reason,finish=stamp(),measured_pair_attempts=len(measured),
                    measured_pairs_verified=sum(r["status"]=="PASS" for r in measured),
                    measured_reparent_validated=sum(r["reparent_write_set_verified"]==1 for r in measured),
                    measured_rekey_validated=sum(r["rekey_write_set_verified"]==1 for r in measured))
    (OUT/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
    (OUT/"stop-reason.txt").write_text(status+"\n"+reason+"\n")
    log("FINAL_STATUS="+status+": "+reason)
    archive=OUT.with_name(OUT.name+"-results.tar.gz")
    with tarfile.open(archive,"w:gz") as f:f.add(OUT,arcname=OUT.name)
    print("RESULT_ARCHIVE="+str(archive),flush=True)
sys.exit(0 if status=="PASS" else 1)
PY
