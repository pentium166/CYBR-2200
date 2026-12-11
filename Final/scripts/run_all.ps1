# Runs procedures P1-P3 on Windows. Tested on Windows with TShark 4.6.9
# Usage: .\scripts\run_all.ps1 -Source C:\path\to\unit42 [-Baseline "C:\path\to\10.28.26 - Copy.pcapng"]
param([Parameter(Mandatory=$true)][string]$Source, [string]$Baseline = "",
      [string]$Wireshark = "C:\Program Files\Wireshark")
$ErrorActionPreference = "Stop"
$PSNativeCommandArgumentPassing = "Legacy"   # same quoting behaviour in PowerShell 5.1 and 7
$Here = Split-Path -Parent $PSScriptRoot
$TShark = Join-Path $Wireshark "tshark.exe"; $CapInfos = Join-Path $Wireshark "capinfos.exe"
$Out = "run_" + (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
New-Item -ItemType Directory -Path "$Out\work" | Out-Null
Start-Transcript -Path "$Out\transcript.txt" | Out-Null
function Say($m) { Write-Host "`n=== $m" }
function T($file, [string]$filter, [string[]]$more = @()) {
  $f = $filter.Replace('"', '\"')
  @(& $TShark -n -r $file -Y $f @more)
}
$C2 = "194.55.224.9"
try {
  Say "Versions"; (Get-Date).ToUniversalTime().ToString("u"); [Environment]::OSVersion.VersionString
  (& $TShark -v)[0]
  Say "P1 preserve and verify"
  $inputs = @()
  foreach ($row in Import-Csv "$Here\detection\expected.csv") {
    if ($row.label -like "boundary_*") { $src = "$Here\detection\$($row.file)" }
    elseif ($row.label -like "*baseline") { $src = $Baseline }
    else { $src = Join-Path $Source $row.file }
    if (-not $src -or -not (Test-Path -LiteralPath $src)) { Write-Host "NOT RUN $($row.label) (file not supplied)"; continue }
    $copy = "$Out\work\$($row.file)"
    Copy-Item -LiteralPath $src -Destination $copy
    Set-ItemProperty -LiteralPath $copy -Name IsReadOnly -Value $true
    $h = (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLower()
    if ($h -ne $row.sha256) { throw "HASH MISMATCH $($row.label): stop and escalate (P1)" }
    Write-Host "HASH OK $($row.label) $h"
    $inputs += $row
  }
  $P = "$Out\work\Wireshark-tutorial-filter-expressions-1-of-5.pcap"
  if (-not (Test-Path $P)) { throw "Target capture missing" }
  & $CapInfos -c -a -e -u $P
  Say "P2 packet to log"
  $posts = T $P "http.request.method==`"POST`" and ip.dst==$C2" @("-T","fields","-E","separator=,","-e","frame.number","-e","frame.time_epoch","-e","tcp.stream","-e","ip.dst","-e","http.request.uri","-e","http.content_length")
  @("frame,time_epoch,tcp_stream,dst,uri,content_length") + $posts | Set-Content "$Out\posts.csv"
  "POST requests: $($posts.Count)"
  "Message header words (version+type, little-endian): count"
  T $P 'http.request.method=="POST"' @("-T","fields","-e","tcp.reassembled.data","-e","tcp.payload") | ForEach-Object {
      $c = $_ -split "`t"; $d = if ($c[0]) { $c[0] } else { $c[1] }
      $d.Substring($d.IndexOf("0d0a0d0a") + 8, 8) } | Group-Object | ForEach-Object { "  $($_.Name): $($_.Count)" }
  "Response status and body length: count"
  T $P "http.response and ip.src==$C2" @("-T","fields","-e","http.response.code","-e","http.content_length") | Group-Object | ForEach-Object { "  $($_.Name): $($_.Count)" }
  $times = $posts | ForEach-Object { [double]::Parse(($_ -split ",")[1], [Globalization.CultureInfo]::InvariantCulture) }
  $gaps = for ($i = 1; $i -lt $times.Count; $i++) { $times[$i] - $times[$i-1] }
  $m = $gaps | Where-Object { $_ -gt 30 } | Measure-Object -Minimum -Maximum -Average
  "Intervals >30s: {0} min={1:N3} mean={2:N3} max={3:N3} ; intervals <=30s: {4}" -f $m.Count, $m.Minimum, $m.Average, $m.Maximum, ($gaps.Count - $m.Count)
  T $P 'udp.port==53' @("-T","fields","-E","separator=,","-E","quote=d","-e","frame.number","-e","dns.flags.response","-e","dns.qry.name","-e","dns.a") | Set-Content "$Out\dns.csv"
  "DNS messages: $((T $P 'udp.port==53').Count)"
  "DNS responses: $((T $P 'udp.port==53 and dns.flags.response==1').Count)"
  "DNS responses with an A record: $((T $P 'udp.port==53 and dns.flags.response==1 and dns.a').Count)"
  "DNS answers equal to ${C2}: $((T $P "dns.a==$C2").Count)"
  & $TShark -n -r $P -q -z "io,phs" | Set-Content "$Out\protocol_hierarchy.txt"
  & $TShark -n -r $P -q -z "conv,ip" | Set-Content "$Out\ip_conversations.txt"
  Select-String -Path "$Out\ip_conversations.txt" -SimpleMatch $C2 | ForEach-Object { $_.Line }
  Say "P3 detection tests"
  $filters = Get-Content "$Here\detection\filters.txt" | Where-Object { $_ -and -not $_.StartsWith("#") } | ForEach-Object {
      $n,$v,$f = $_.Split("|", 3); [pscustomobject]@{name=$n; ver=$v; filter=$f} }
  $results = foreach ($row in $inputs) {
    foreach ($f in $filters) {
      $frames = T "$Out\work\$($row.file)" $f.filter @("-T","fields","-e","frame.number")
      if ($LASTEXITCODE -ne 0) { throw "tshark rejected filter $($f.name)" }
      $frames | Set-Content "$Out\frames_$($row.label)_$($f.name).txt"
      $exp = [int]$row.($f.name)
      [pscustomobject]@{label=$row.label; filter=$f.name; version=$f.ver; expected=$exp; actual=$frames.Count
                        result=$(if ($frames.Count -eq $exp) {"PASS"} else {"FAIL"})}
    }
  }
  $results | Export-Csv "$Out\test_results.csv" -NoTypeInformation
  $results | Format-Table -AutoSize | Out-String | Write-Host
  "Boundary frames matched:"
  foreach ($f in $filters) { "  $($f.name): $((Get-Content "$Out\frames_boundary_synthetic_$($f.name).txt") -join ' ')" }
  "FAIL rows: $(@($results | Where-Object result -eq 'FAIL').Count)"
}
finally { Stop-Transcript | Out-Null }
