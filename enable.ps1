# Touch the sentinel file. The waiting thread in lib.rs picks it up and installs hooks

param([string]$IP)

$FTP_PORT = 5000
$SENTINEL = "/atmosphere/contents/01006A800016E000/call_sniffer.enable"

if (-not $IP) {
    $f = "$env:USERPROFILE\.switch\ip_addr.txt"
    if (Test-Path $f) { $IP = (Get-Content $f -Raw).Trim() }
}
if (-not $IP) {
    Write-Host "Switch IP unknown. set ~/.switch/ip_addr.txt or pass -IP" -ForegroundColor Red
    exit 1
}

$CRED = ""
$authFile = "$env:USERPROFILE\.switch\ftp_auth.txt"
if (Test-Path $authFile) { $CRED = (Get-Content $authFile -Raw).Trim() }

function Curl-Args { param([string[]]$Extra) if ($CRED) { return @("-u", $CRED) + $Extra } else { return $Extra } }

Write-Host "touching sentinel..." -ForegroundColor Cyan
"" | & curl.exe @(Curl-Args @("-s", "-T", "-", "ftp://${IP}:${FTP_PORT}${SENTINEL}", "--ftp-pasv"))
if ($LASTEXITCODE -eq 0) {
    Write-Host "hook install triggered" -ForegroundColor Green
} else {
    Write-Host "FTP failed" -ForegroundColor Red
    exit 1
}
