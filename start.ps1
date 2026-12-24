<#
.SYNOPSIS
    Sets up and starts NetWatch with one command.

.DESCRIPTION
    Creates the virtual environment on the first run, installs the
    packages again only when requirements.txt changes, checks packet
    capture (Npcap and administrator rights), starts NetWatch and opens
    the dashboard in the browser.

.PARAMETER Port
    Port for the dashboard. Same as setting NETWATCH_PORT.

.PARAMETER NoBrowser
    Do not open the browser.

.PARAMETER Elevate
    Start NetWatch in a new window with administrator rights, which
    live capture may need. Windows asks for permission first.

.PARAMETER Check
    Only set up and check; do not start NetWatch.

.EXAMPLE
    .\start.ps1

.EXAMPLE
    .\start.ps1 -Port 5050 -NoBrowser
#>

[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int]$Port,

    [switch]$NoBrowser,

    [switch]$Elevate,

    [switch]$Check
)

# Windows PowerShell 5.1 ile de çalışır. Yerel komutların hata
# çıktısı 5.1'de "Stop" ile hataya dönüştüğü için çıkış kodları
# $LASTEXITCODE ile ayrıca kontrol edilir.
$ErrorActionPreference = "Continue"

$ProjectDir = $PSScriptRoot
$VenvDir = Join-Path $ProjectDir "venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$Requirements = Join-Path $ProjectDir "requirements.txt"
$RequirementsStamp = Join-Path $VenvDir ".netwatch-requirements"
$MinimumPython = [version]"3.10"


function Write-Step([string]$Text) {
    Write-Host "==> $Text" -ForegroundColor Cyan
}


function Write-Note([string]$Text) {
    Write-Host "    $Text" -ForegroundColor Yellow
}


function Stop-WithError([string]$Text) {
    Write-Host "NetWatch could not start: $Text" -ForegroundColor Red
    exit 1
}


function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal $identity

    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}


function Test-PortInUse([int]$Number) {
    $client = New-Object System.Net.Sockets.TcpClient

    try {
        $client.Connect("127.0.0.1", $Number)
        return $true
    }
    catch {
        return $false
    }
    finally {
        $client.Dispose()
    }
}


# Sırayla py -3, python ve python3 denenir. Microsoft Store'un
# yer tutucu "python" komutu sürüm yazmadığı için atlanır.
function Find-Python {
    foreach ($candidate in @("py -3", "python", "python3")) {
        $parts = $candidate -split " "
        $command = $parts[0]
        $arguments = @($parts | Select-Object -Skip 1)

        if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
            continue
        }

        try {
            $version = & $command @arguments -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        }
        catch {
            continue
        }

        if ($LASTEXITCODE -ne 0 -or -not $version) {
            continue
        }

        if ([version]"$version".Trim() -ge $MinimumPython) {
            return @{ Command = $command; Arguments = $arguments; Version = "$version".Trim() }
        }

        Write-Note "$candidate is Python $version; NetWatch needs $MinimumPython or newer."
    }

    return $null
}


function Initialize-Environment {
    if (-not (Test-Path $VenvPython)) {
        if (Test-Path $VenvDir) {
            Stop-WithError ("The venv folder exists but has no Scripts\python.exe. " +
                "Delete or rename the venv folder and run this script again.")
        }

        $python = Find-Python

        if ($null -eq $python) {
            Stop-WithError ("Python $MinimumPython or newer was not found. " +
                "Install it from https://www.python.org/downloads/ and tick 'Add python.exe to PATH'.")
        }

        Write-Step "Creating the virtual environment with Python $($python.Version)"
        & $python.Command @($python.Arguments) -m venv $VenvDir

        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $VenvPython)) {
            Stop-WithError "The virtual environment could not be created."
        }
    }

    # Paketler yalnızca requirements.txt değiştiğinde yeniden kurulur;
    # sonraki başlatmalarda internet bağlantısı gerekmez.
    $hash = (Get-FileHash $Requirements -Algorithm SHA256).Hash
    $saved = if (Test-Path $RequirementsStamp) { (Get-Content $RequirementsStamp -Raw).Trim() } else { "" }

    if ($hash -ne $saved) {
        Write-Step "Installing the packages in requirements.txt (this can take a minute)"
        & $VenvPython -m pip install --quiet --disable-pip-version-check -r $Requirements

        if ($LASTEXITCODE -ne 0) {
            Stop-WithError "The packages could not be installed. Check the internet connection and try again."
        }

        Set-Content -Path $RequirementsStamp -Value $hash -Encoding ascii
    }
    else {
        Write-Step "Packages are up to date"
    }
}


function Test-Capture {
    $npcap = Join-Path $env:SystemRoot "System32\Npcap\wpcap.dll"

    if (Test-Path $npcap) {
        Write-Step "Npcap is installed"
    }
    else {
        Write-Note "Npcap was not found, so live capture will not start and NetWatch will show sample data."
        Write-Note "Install it from https://npcap.com/ to watch the real network."
    }

    if (-not (Test-Administrator)) {
        Write-Note "Running without administrator rights. If the dashboard shows Sample Data, run: .\start.ps1 -Elevate"
    }
}


function Start-Elevated {
    # Yalnızca bu pencerede tanımlanan değişkenler yönetici
    # penceresine geçmez; değerleri değil yalnızca adları yazılır.
    $local = Get-ChildItem Env: | Where-Object {
        $_.Name -like "NETWATCH_*" -and
        -not [Environment]::GetEnvironmentVariable($_.Name, "User") -and
        -not [Environment]::GetEnvironmentVariable($_.Name, "Machine")
    }

    foreach ($variable in $local) {
        Write-Note "$($variable.Name) is set only in this window and will not reach the new window."
    }

    $arguments = @("-NoProfile", "-NoExit", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"")

    if ($Port) { $arguments += @("-Port", "$Port") }
    if ($NoBrowser) { $arguments += "-NoBrowser" }

    try {
        Start-Process powershell.exe -Verb RunAs -WorkingDirectory $ProjectDir -ArgumentList $arguments -ErrorAction Stop
    }
    catch {
        Stop-WithError "Administrator rights were not granted."
    }

    Write-Step "NetWatch is starting in a new administrator window"
    exit 0
}


if ($Elevate -and -not (Test-Administrator)) {
    Start-Elevated
}

Set-Location $ProjectDir

Initialize-Environment
Test-Capture

if ($Port) {
    $env:NETWATCH_PORT = "$Port"
}

$dashboardPort = 5000

if ($env:NETWATCH_PORT -match "^\d+$" -and [int]$env:NETWATCH_PORT -ge 1 -and [int]$env:NETWATCH_PORT -le 65535) {
    $dashboardPort = [int]$env:NETWATCH_PORT
}

$url = "http://127.0.0.1:$dashboardPort"

if ($Check) {
    Write-Step "Setup is complete. Start NetWatch with: .\start.ps1"
    exit 0
}

if (Test-PortInUse $dashboardPort) {
    Stop-WithError ("Port $dashboardPort is already in use. If NetWatch is already running, " +
        "open $url; otherwise choose another port, for example: .\start.ps1 -Port 5050")
}

# Tarayıcı, panel cevap vermeye başlayınca açılır.
$browserJob = $null

if (-not $NoBrowser) {
    $browserJob = Start-Job -ArgumentList $dashboardPort, $url -ScriptBlock {
        param($Number, $Address)

        for ($attempt = 0; $attempt -lt 120; $attempt++) {
            $client = New-Object System.Net.Sockets.TcpClient

            try {
                $client.Connect("127.0.0.1", $Number)
                Start-Process $Address
                return
            }
            catch {
                Start-Sleep -Milliseconds 500
            }
            finally {
                $client.Dispose()
            }
        }
    }
}

Write-Step "Starting NetWatch at $url (press Ctrl+C to stop)"

try {
    & $VenvPython (Join-Path $ProjectDir "app.py")
    $exitCode = $LASTEXITCODE
}
finally {
    if ($null -ne $browserJob) {
        Remove-Job $browserJob -Force
    }
}

exit $exitCode
