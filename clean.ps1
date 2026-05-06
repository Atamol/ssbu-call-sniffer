# Delete all call_sniffer_*.log from Switch
# sentinel is preserved by default. use -WithSentinel to also remove it

param(
    [string]$IP,
    [switch]$WithSentinel
)

$FTP_PORT = 5000
$REMOTE_DIR = "/atmosphere/contents/01006A800016E000"
$LOG_PREFIX = "call_sniffer"
$SENTINEL = "${REMOTE_DIR}/call_sniffer.enable"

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

function Bulk-Delete {
    param([string[]]$Paths)
    if ($Paths.Count -eq 0) { return }
    $qs = @()
    foreach ($p in $Paths) { $qs += @("-Q", "*DELE $p") }
    & curl.exe @(Curl-Args ($qs + @("-s", "-o", "NUL", "ftp://${IP}:${FTP_PORT}/", "--ftp-pasv"))) 2>$null
    $LASTEXITCODE = 0
}

$listing = & curl.exe @(Curl-Args @("-s", "ftp://${IP}:${FTP_PORT}${REMOTE_DIR}/", "--ftp-pasv")) 2>$null
$LASTEXITCODE = 0
$paths = @()
foreach ($line in ($listing -split "`r?`n")) {
    if (-not ($line -match "^-")) { continue }
    $parts = $line -split '\s+'
    if ($parts.Count -lt 2) { continue }
    $name = $parts[-1]
    if ($name -match "^${LOG_PREFIX}.*\.log$") { $paths += "${REMOTE_DIR}/${name}" }
}

if ($WithSentinel) { $paths += $SENTINEL }

if ($paths.Count -eq 0) {
    Write-Host "nothing to delete" -ForegroundColor Yellow
    exit 0
}

Write-Host "deleting $($paths.Count) item(s)..." -ForegroundColor Yellow
Bulk-Delete $paths
Write-Host "done" -ForegroundColor Green
