# Remove the sentinel file. Next NRO load will not install hooks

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

Write-Host "removing sentinel..." -ForegroundColor Yellow
& curl.exe @(Curl-Args @("-s", "-o", "NUL", "ftp://${IP}:${FTP_PORT}/", "-Q", "*DELE ${SENTINEL}", "--ftp-pasv")) 2>$null
$LASTEXITCODE = 0
Write-Host "sentinel removed" -ForegroundColor Green
