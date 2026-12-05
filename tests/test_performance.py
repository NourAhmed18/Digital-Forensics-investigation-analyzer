import yara, time, statistics, json
from test_precision import ROOT, fixtures
rules=yara.compile(filepaths={p.stem:str(p) for p in sorted((ROOT/'rules').glob('*.yar'))})
rows=fixtures(); times=[]
for _ in range(5):
    start=time.perf_counter()
    for _,data,_,_ in rows: rules.match(data=data,timeout=10)
    times.append(time.perf_counter()-start)
result=dict(repeats=5,cases_per_repeat=len(rows),seconds=times,median_seconds=statistics.median(times),bytes_per_repeat=sum(len(r[1]) for r in rows),scope='in-memory synthetic scan only; compilation excluded')
(ROOT/'docs'/'performance_results.json').write_text(json.dumps(result,indent=2)); print(json.dumps(result,indent=2))
