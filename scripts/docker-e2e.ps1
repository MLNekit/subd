# End-to-end check of the built image, as a real test:
#   docker build -t subd-e2e .
#   pwsh scripts/docker-e2e.ps1
# It exercises the HTTP surface (health, the share allowlist, token auth) and
# the stop behaviour: `subd serve` is PID 1, so without a SIGTERM handler
# `docker stop` waits out the timeout and SIGKILLs it (exit 137).
param(
    [string]$Image = "subd-e2e",
    [string]$Name = "subd-e2e"
)
$ErrorActionPreference = "Stop"

$root = Join-Path ([System.IO.Path]::GetTempPath()) "subd-docker-e2e"
Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path (Join-Path $root "data") -Force | Out-Null
# the registry is served under no name: the allowlist must answer 404, not a leak
Set-Content -Path (Join-Path $root "data/registry.json") -Value '{"secret-uuid@host:443":{"wins":1}}'
Set-Content -Path (Join-Path $root "data/main.json") -Value '[{"type":"vless","server":"h.com","port":443,"name":"node"}]'
Set-Content -Path (Join-Path $root "token") -Value "tok123"
@"
{"sources":[],"collection":"main","data_dir":"/data","listen":"0.0.0.0:18081","token_file":"/etc/subd/token"}
"@ | Set-Content (Join-Path $root "config.json")

docker rm -f $Name 2>$null | Out-Null
docker run -d --name $Name `
    -p 127.0.0.1:19302:18081 `
    -v "$(Join-Path $root 'data'):/data" `
    -v "$(Join-Path $root 'config.json'):/etc/subd/config.json:ro" `
    -v "$(Join-Path $root 'token'):/etc/subd/token:ro" `
    $Image subd serve /etc/subd/config.json | Out-Null
if ($LASTEXITCODE -ne 0) { throw "cannot start the container from $Image" }
$failed = $null
try {
    $up = $false
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 300
        try {
            $h = Invoke-WebRequest -SkipHttpErrorCheck "http://127.0.0.1:19302/health"
        } catch { continue } # not listening yet
        if ($h.StatusCode -eq 200) { $up = $true; break }
    }
    if (-not $up) { throw "container did not answer on the mapped port" }
    "health: $($h.StatusCode) $($h.Content)"
    if ($h.Content -ne "ok") { throw "health body: $($h.Content)" }
    $reg = Invoke-WebRequest -SkipHttpErrorCheck "http://127.0.0.1:19302/share/registry?target=json&token=tok123"
    "registry: $($reg.StatusCode) leak=$($reg.Content -match 'secret-uuid')"
    if ($reg.StatusCode -ne 404 -or $reg.Content -match 'secret-uuid') { throw "registry was served" }
    $no = Invoke-WebRequest -SkipHttpErrorCheck "http://127.0.0.1:19302/share/main"
    "token-missing: $($no.StatusCode)"
    if ($no.StatusCode -ne 404) { throw "no token accepted" }
    $bad = Invoke-WebRequest -SkipHttpErrorCheck "http://127.0.0.1:19302/share/main?token=wrong"
    "token-wrong: $($bad.StatusCode)"
    if ($bad.StatusCode -ne 404) { throw "wrong token accepted" }
    $ok = Invoke-WebRequest -SkipHttpErrorCheck "http://127.0.0.1:19302/share/col/main?token=tok123"
    "collection: $($ok.StatusCode)"
    if ($ok.StatusCode -ne 200) { throw "valid token refused" }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    docker stop --time 10 $Name | Out-Null
    $sw.Stop()
    $code = docker inspect -f '{{.State.ExitCode}}' $Name
    "stop: $([math]::Round($sw.Elapsed.TotalSeconds, 1))s exit=$code"
    # a kill-by-timeout takes the full 10 s and exits 137
    if ($code -ne "0" -or $sw.Elapsed.TotalSeconds -ge 8) { throw "stop was not clean ($code, $([math]::Round($sw.Elapsed.TotalSeconds, 1))s)" }
} catch {
    $failed = $_
    docker logs $Name 2>&1 | Select-Object -Last 20
} finally {
    docker rm -f $Name 2>$null | Out-Null
    Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue
}
if ($failed) { throw $failed }
"docker e2e: ok"
