# Pull all call_sniffer_*.log from Switch to the current dir
# by default also deletes the fetched files from Switch (no point keeping a copy)
# use -Keep to leave them on Switch

param(
    [string]$IP,
    [switch]$Keep
)

$FTP_PORT = 5000
$REMOTE_DIR = "/atmosphere/contents/01006A800016E000"
$LOG_PREFIX = "call_sniffer"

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

# parse Unix-style LIST output (sys-ftpd's NLST is unreliable)
$listing = & curl.exe @(Curl-Args @("-s", "ftp://${IP}:${FTP_PORT}${REMOTE_DIR}/", "--ftp-pasv")) 2>$null
$LASTEXITCODE = 0
$names = @()
foreach ($line in ($listing -split "`r?`n")) {
    if (-not ($line -match "^-")) { continue }
    $parts = $line -split '\s+'
    if ($parts.Count -lt 2) { continue }
    $name = $parts[-1]
    if ($name -match "^${LOG_PREFIX}.*\.log$") { $names += $name }
}

if ($names.Count -eq 0) {
    Write-Host "no sniffer logs on Switch" -ForegroundColor Yellow
    exit 0
}

Write-Host "found on Switch: $($names -join ', ')" -ForegroundColor Cyan
$got = 0
$fetchedNames = @()
foreach ($name in $names) {
    $remote = "ftp://${IP}:${FTP_PORT}${REMOTE_DIR}/${name}"
    $localFile = $name
    & curl.exe @(Curl-Args @("-s", "-f", $remote, "--ftp-pasv", "-o", $localFile)) 2>$null
    if ($LASTEXITCODE -eq 0 -and (Test-Path $localFile) -and ((Get-Item $localFile).Length -gt 0)) {
        $size = (Get-Item $localFile).Length
        Write-Host ("fetched {0} ({1:N0} bytes)" -f $localFile, $size) -ForegroundColor Green
        $got = $got + 1
        $fetchedNames += $name
    } else {
        if (Test-Path $localFile) { Remove-Item $localFile }
        Write-Host "skip $name (empty or locked by writer)" -ForegroundColor DarkYellow
    }
}
$LASTEXITCODE = 0
Write-Host "fetched $got segments" -ForegroundColor Cyan

if (-not $Keep -and $fetchedNames.Count -gt 0) {
    Write-Host "deleting fetched logs from Switch..." -ForegroundColor Yellow
    $paths = @()
    foreach ($name in $fetchedNames) { $paths += "${REMOTE_DIR}/${name}" }
    Bulk-Delete $paths
}
