param(
    [string]$Interface = "4",
    [string]$LogDir = "D:\StarResonanceResearch\runtime_observe\logs",
    [string]$RunId = "",
    [int]$DurationSeconds = 900,
    [int]$RingDurationSeconds = 30,
    [int]$RingFiles = 60,
    [string]$CaptureFilter = "tcp or udp"
)

$ErrorActionPreference = "Stop"

if (-not $RunId) {
    $RunId = Get-Date -Format "yyyyMMdd-HHmmss"
}

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

$dumpcap = "C:\Program Files\Wireshark\dumpcap.exe"
if (-not (Test-Path -LiteralPath $dumpcap)) {
    throw "dumpcap.exe not found: $dumpcap"
}

$pcapPath = Join-Path $LogDir "login_capture_$RunId.pcapng"
$logPath = Join-Path $LogDir "login_capture_$RunId.log"

"$(Get-Date -Format o) starting dumpcap capture interface=$Interface duration=$DurationSeconds ring_duration=$RingDurationSeconds ring_files=$RingFiles filter=$CaptureFilter output_base=$pcapPath" |
    Tee-Object -FilePath $logPath -Append

& $dumpcap -i $Interface -f $CaptureFilter -a "duration:$DurationSeconds" -b "duration:$RingDurationSeconds" -b "files:$RingFiles" -w $pcapPath 2>&1 |
    Tee-Object -FilePath $logPath -Append

"$(Get-Date -Format o) dumpcap capture finished output_base=$pcapPath" |
    Tee-Object -FilePath $logPath -Append
