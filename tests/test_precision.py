"""Inert, deterministic regression fixtures; no payload execution."""
import json, sys, time, hashlib, platform
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
from baseline_fixtures import CASES, dll
ROOT=Path(__file__).resolve().parents[1]
R=["Persistence_RunKey_Script","Persistence_Startup_Script","DLL_Process_Manipulation_Indicators","DLL_Dynamic_Resolution_Indicators","Webshell_PHP_Request_Execution","Webshell_ASPX_Process_Indicators"]
GROUPS=["persistence_positive","dll_positive","webshell_positive","persistence_negative","dll_negative","webshell_negative","edge"]
def fixtures():
    rows=[]
    baseline_groups=[0,0,1,1,2,2,3,3,4,4,6,5,5,6,6,5]
    for (name,data,expected),g in zip(CASES,baseline_groups): rows.append((name,data,expected,GROUPS[g]))
    def add(g,data,expected=()):
        rows.append((f"{GROUPS[g]}_{len(rows):03}",data,set(expected),GROUPS[g]))
    def enc(s,i): return s.encode('utf-16le' if i%2 else 'ascii')
    for i in range(18):
        j=i%2; key=[r'CurrentVersion\Run',r'Start Menu\Programs\Startup'][j]
        s=' '.join([key,['powershell','wscript.exe'][i//2%2],['AppData','%TEMP%'][i//4%2]])
        add(0,enc(s.upper() if i%3==0 else s,i//2),[R[j]])
        j=i%2; words=[['VirtualAllocEx','WriteProcessMemory','CreateRemoteThread'],['GetProcAddress','LoadLibrary','WriteProcessMemory']][j]
        words=words[i//2%3:]+words[:i//2%3]; add(1,dll(enc((' | ' if i%3 else '\n').join(words),i//2)),[R[2+j]])
        if j==0: add(2,("<?php /* "+['$_GET','$_POST','$_REQUEST'][i//2%3]+' '+['system (','shell_exec(','passthru ('][i//6%3]+' */').encode(),[R[4]])
        else: add(2,enc('<%@ Page /* Request[ '+['ProcessStartInfo','System.Diagnostics.Process'][i//2%2]+' RedirectStandardOutput */',i//2),[R[5]])
    for i in range(28):
        key=[r'CurrentVersion\Run',r'Start Menu\Programs\Startup'][i%2]
        s=[key+' notepad.exe AppData',key+' powershell Program Files','powershell AppData normal log',key+' calculator'][i//2%4]
        add(3,enc(s,i//8))
        words=[b'VirtualAllocEx WriteProcessMemory',b'GetProcAddress LoadLibrary',b'WriteProcessMemory CreateRemoteThread',b'VirtualAllocEx WriteProcessMemory CreateRemoteThread'][i%4]
        add(4,dll(words,0 if i%4==3 else 0x2000) if i//4%2==0 else words)
    for i in range(27):
        s=['<?php /* $_GET htmlspecialchars( */','<?php /* system( */','/* $_POST system( */','<%@ Page /* Request[ ProcessStartInfo */','<%@ Page /* ProcessStartInfo RedirectStandardOutput */','<%@ Page /* Request[ RedirectStandardOutput */'][i%6]
        add(5,(s+' '*(i//6)).encode())
    # Boundary and mixed-indicator cases. Text is inert and never executed.
    for i in range(27):
        mode=i%9; n=i//9
        if mode==0: add(6,b'MZ'+b'\0'*(n+1))
        elif mode==1: add(6,b'\0'*(64+n))
        elif mode==2: add(6,(b'<?php /* $_GET system( */').ljust(2*1024*1024+n-1,b' '),[R[4]] if n==0 else [])
        elif mode==3: add(6,b'CurrentVersion\\Run powershell AppData Start Menu\\Programs\\Startup',[R[0],R[1]])
        elif mode==4: add(6,dll(b'VirtualAllocEx WriteProcessMemory CreateRemoteThread GetProcAddress LoadLibrary'),[R[2],R[3]])
        elif mode==5: add(6,b'<?php /* $_GET system( */ <%@ Page /* Request[ ProcessStartInfo RedirectStandardOutput */',[R[4],R[5]])
        elif mode==6: add(6,b'<?php /* $_GET ecosystem( */')
        elif mode==7: add(6,dll(b'VirtualAllocEx WriteProcessMemory CreateRemoteThread')[:70+n])
        else: add(6,b'ordinary text '+bytes([65+n]))
    assert len(rows)==180
    assert Counter(r[3] for r in rows)==dict(zip(GROUPS,[20,20,20,30,30,30,30]))
    return rows

def metrics(pairs):
    tp=sum(e and a for e,a in pairs); fp=sum(not e and a for e,a in pairs); tn=sum(not e and not a for e,a in pairs); fn=sum(e and not a for e,a in pairs)
    def div(a,b): return a/b if b else None
    return dict(tp=tp,fp=fp,tn=tn,fn=fn,precision=div(tp,tp+fp),recall=div(tp,tp+fn),accuracy=div(tp+tn,len(pairs)),f1=div(2*tp,2*tp+fp+fn),false_positive_rate=div(fp,fp+tn))
def main():
    import yara
    paths={p.stem:str(p) for p in sorted((ROOT/'rules').glob('*.yar'))}; rules=yara.compile(filepaths=paths)
    rows=[]
    for name,data,expected,group in fixtures():
        start=time.perf_counter(); actual={m.rule for m in rules.match(data=data,timeout=10)}; elapsed=time.perf_counter()-start
        rows.append(dict(case=name,group=group,expected=sorted(expected),actual=sorted(actual),passed=actual==expected,bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),scan_ms=elapsed*1000))
    def calc(rs): return metrics([(bool(r['expected']),bool(r['actual'])) for r in rs])
    result=dict(timestamp=datetime.now(timezone.utc).isoformat(),python=platform.python_version(),yara_version=yara.__version__,scope='synthetic regression fixtures only',**calc(rows),exact_rule_matches=sum(r['passed'] for r in rows),total=len(rows),unique_fixture_hashes=len({r['sha256'] for r in rows}),per_rule={name:metrics([(name in r['expected'],name in r['actual']) for r in rows]) for name in R},per_group={g:calc([r for r in rows if r['group']==g]) for g in GROUPS},rule_hashes={k:hashlib.sha256(Path(v).read_bytes()).hexdigest() for k,v in paths.items()},scan_total_ms=sum(r['scan_ms'] for r in rows),cases=rows)
    out=ROOT/'docs'; (out/'precision_results.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    lines=['# Extended precision test report','',f"Executed: {result['timestamp']} | YARA {result['yara_version']} | Python {result['python']}",'','Synthetic regression fixtures only; not independent malware validation.','','| Metric | Measured |','|---|---:|']
    for k in ['tp','tn','fp','fn','precision','recall','accuracy','f1','false_positive_rate','exact_rule_matches','total','unique_fixture_hashes','scan_total_ms']: lines.append(f'| {k} | {result[k]} |')
    lines+=['','| Rule | TP | TN | FP | FN | Precision | Recall |','|---|---:|---:|---:|---:|---:|---:|']
    for name,m in result['per_rule'].items(): lines.append('| '+name+' | '+' | '.join(str(m[k]) for k in ['tp','tn','fp','fn','precision','recall'])+' |')
    lines+=['','## Exact-match failures']+[f"- {r['case']}: expected {r['expected']}; actual {r['actual']}" for r in rows if not r['passed']]+['','Full case results and hashes are in precision_results.json. Timing is local and excludes compilation. Repeated patterns and mixed fixtures do not constitute independent real-world samples. Matches require analyst review.']
    (out/'PRECISION_TEST_REPORT.md').write_text('\n'.join(lines),encoding='utf-8')
    print(json.dumps({k:v for k,v in result.items() if k!='cases'},indent=2)); return 0 if all(r['passed'] for r in rows) else 1
if __name__=='__main__': sys.exit(main())
