# Ambil gambar Kibana Discover dari data run2 dengan Edge headless (hanya baca).
$u = "http://localhost:5601/app/discover#/?_g=(filters:!(),refreshInterval:(pause:!t,value:60000),time:(from:'2026-12-28T07:43:30.000Z',to:'2026-12-28T07:47:30.000Z'))&_a=(breakdownField:classification.keyword,columns:!(classification,threat_score,mitre.technique_id,src_pseudo,response.action),dataSource:(dataViewId:aisoc-alerts-v,type:dataView),filters:!(),hideChart:!f,interval:auto,query:(language:kuery,query:''),sort:!(!('@timestamp',desc)))"
$e = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
$o = Join-Path (Resolve-Path "$PSScriptRoot\..").Path "results\run2\siem_discover.png"
$p = Start-Process $e -PassThru -ArgumentList @("--headless=new","--disable-gpu","--no-first-run","--user-data-dir=$env:TEMP\edge-kibana","--window-size=1400,860","--force-device-scale-factor=1.6","--timeout=45000","--virtual-time-budget=45000","--screenshot=`"$o`"","`"$u`"")
$p.WaitForExit(80000) | Out-Null
Get-Item $o | Select-Object Length, LastWriteTime
