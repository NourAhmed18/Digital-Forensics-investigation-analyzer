"""Read-only synthetic tests; fixtures are inert bytes, never executed."""
import json
from pathlib import Path
import struct
import sys
from datetime import datetime, timezone
ROOT = Path(__file__).resolve().parents[1]
def dll(text, flag=0x2000):
    b = bytearray(88)
    b[:2] = b'MZ'
    struct.pack_into('<I', b, 60, 64)
    b[64:68] = b'PE\0\0'
    struct.pack_into('<H', b, 86, flag)
    return bytes(b) + text
CASES = [
 ('run_positive', b'CurrentVersion\\Run powershell AppData', {'Persistence_RunKey_Script'}),
 ('startup_positive', 'Start Menu\\Programs\\Startup wscript.exe %TEMP%'.encode('utf-16le'), {'Persistence_Startup_Script'}),
 ('dll_positive', dll(b'VirtualAllocEx WriteProcessMemory CreateRemoteThread'), {'DLL_Process_Manipulation_Indicators'}),
 ('dll_dynamic_positive', dll(b'GetProcAddress LoadLibrary WriteProcessMemory'), {'DLL_Dynamic_Resolution_Indicators'}),
 ('php_positive', b'<?php /* $_POST system( */', {'Webshell_PHP_Request_Execution'}),
 ('aspx_positive', b'<%@ Page /* Request[ ProcessStartInfo RedirectStandardOutput */', {'Webshell_ASPX_Process_Indicators'}),
 ('run_negative', b'CurrentVersion\\Run notepad.exe Program Files', set()),
 ('startup_negative', b'Start Menu\\Programs\\Startup calculator', set()),
 ('dll_negative', dll(b'GetProcAddress LoadLibrary'), set()),
 ('exe_negative', dll(b'VirtualAllocEx WriteProcessMemory CreateRemoteThread', 0), set()),
 ('text_negative', b'VirtualAllocEx WriteProcessMemory CreateRemoteThread', set()),
 ('php_negative', b'<?php /* $_GET htmlspecialchars( */', set()),
 ('aspx_negative', b'<%@ Page /* Request[ Label.Text */', set()),
 ('empty_negative', b'', set()),
 ('truncated_negative', b'MZ', set()),
 ('php_multi_negative', b'<?php /* system( */', set()),
]
def ratio(a,b): return a/b if b else None
def main():
    import yara
    paths = {p.stem: str(p) for p in sorted((ROOT/'rules').glob('*.yar'))}
    if not paths: raise RuntimeError('No rules found')
    rules = yara.compile(filepaths=paths)
    rows=[]; tp=fp=tn=fn=0
    for name, data, expected in CASES:
        actual={m.rule for m in rules.match(data=data, timeout=10)}
        tp += bool(expected and actual); fp += bool(not expected and actual)
        tn += bool(not expected and not actual); fn += bool(expected and not actual)
        rows.append(dict(case=name, expected=sorted(expected), actual=sorted(actual), passed=expected==actual))
    report=dict(timestamp=datetime.now(timezone.utc).isoformat(), yara_version=yara.__version__, scope='synthetic fixtures only; binary case metrics', tp=tp,fp=fp,tn=tn,fn=fn,precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),false_positive_rate=ratio(fp,fp+tn),exact_rule_matches=sum(r['passed'] for r in rows),cases=rows)
    out=ROOT/'docs'/'precision_results.json'; out.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report,indent=2)); return 0 if all(r['passed'] for r in rows) else 1
if __name__=='__main__': sys.exit(main())
