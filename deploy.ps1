param(
    [string]$IP,
    [switch]$KeepLogs       # by default deploy wipes old logs since the catalog likely changed
)

$FTP_PORT = 5000
$REMOTE_DIR = "/atmosphere/contents/01006A800016E000"
$NRO = "target/aarch64-skyline-switch/release/libssbu_call_sniffer.nro"
$REMOTE_NRO = "${REMOTE_DIR}/romfs/skyline/plugins/libssbu_call_sniffer.nro"
$DISABLED_NRO = $REMOTE_NRO -replace '/plugins/', '/disabled_plugins/'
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
if (Test-Path $authFile) {
    $CRED = (Get-Content $authFile -Raw).Trim()
} else {
    $ans = Read-Host "FTP auth not configured. require auth? (y/n)"
    if ($ans -eq 'y') {
        $u = Read-Host "FTP user"
        $p = Read-Host "FTP password"
        $CRED = "${u}:${p}"
        Set-Content $authFile $CRED
    } else {
        Set-Content $authFile ""
    }
}

function Curl-Args { param([string[]]$Extra) if ($CRED) { return @("-u", $CRED) + $Extra } else { return $Extra } }

# batch many DELE commands in one ftp connection. -o NUL drops the dir listing
# *DELE prefix makes curl ignore failures (missing files) instead of aborting the rest
function Bulk-Delete {
    param([string[]]$Paths)
    if ($Paths.Count -eq 0) { return }
    $qs = @()
    foreach ($p in $Paths) { $qs += @("-Q", "*DELE $p") }
    & curl.exe @(Curl-Args ($qs + @("-s", "-o", "NUL", "ftp://${IP}:${FTP_PORT}/", "--ftp-pasv"))) 2>$null
    $LASTEXITCODE = 0
}

cargo skyline build --release
if ($LASTEXITCODE -ne 0) { exit 1 }

Write-Host "clearing disabled_plugins copy..." -ForegroundColor Cyan
Bulk-Delete @($DISABLED_NRO)

Write-Host "uploading NRO to $IP..." -ForegroundColor Cyan
& curl.exe @(Curl-Args @("-T", $NRO, "ftp://${IP}:${FTP_PORT}${REMOTE_NRO}", "--ftp-pasv"))
if ($LASTEXITCODE -ne 0) {
    Write-Host "FTP upload failed" -ForegroundColor Red
    exit 1
}

if (-not $KeepLogs) {
    Write-Host "cleaning old Switch logs and sentinel..." -ForegroundColor Yellow
    $listing = & curl.exe @(Curl-Args @("-s", "ftp://${IP}:${FTP_PORT}${REMOTE_DIR}/", "--ftp-pasv")) 2>$null
    $LASTEXITCODE = 0
    $paths = @($SENTINEL)
    foreach ($line in ($listing -split "`r?`n")) {
        if (-not ($line -match "^-")) { continue }
        $parts = $line -split '\s+'
        if ($parts.Count -lt 2) { continue }
        $name = $parts[-1]
        if ($name -match "^${LOG_PREFIX}.*\.log$") {
            $paths += "${REMOTE_DIR}/${name}"
        }
    }
    Bulk-Delete $paths
}

Write-Host "deployed. restart the game" -ForegroundColor Green
