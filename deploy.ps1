param(
    [switch]$Build,
    [switch]$LaunchDesktop,
    [switch]$UpdateStartupTask,
    [string]$DesktopDir = $env:RUSTKVM_DEPLOY_DIR,
    [string]$LaptopHost = $env:RUSTKVM_LAPTOP_HOST
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($DesktopDir)) {
    $DesktopDir = Join-Path $RepoRoot "dist"
}
$BuildExe = Join-Path $RepoRoot "target\release\rust-kvm.exe"

if ($Build) {
    Write-Host "[1/3] Building release binary in $RepoRoot\target\release..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }
    } finally {
        Pop-Location
    }
}

if (-not (Test-Path $BuildExe)) {
    throw "Release binary not found: $BuildExe (pass -Build to compile first)"
}

$srcInfo = Get-Item $BuildExe
Write-Host ("Source: {0} | Size: {1} bytes | Version: {2}" -f $srcInfo.FullName, $srcInfo.Length, $srcInfo.VersionInfo.FileVersion) -ForegroundColor Green

# ---------------------------------------------------------------------------
# Desktop deployment -> <DesktopDir>\rust-kvm.exe
# ---------------------------------------------------------------------------
Write-Host "`n[2/3] Deploying to Desktop ($DesktopDir)..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $DesktopDir | Out-Null
$BuildExeFull = [System.IO.Path]::GetFullPath($BuildExe)
$DesktopDirFull = [System.IO.Path]::GetFullPath($DesktopDir)
$DesktopExe = Join-Path $DesktopDirFull "rust-kvm.exe"
$DesktopBak = Join-Path $DesktopDirFull "rust-kvm.old.exe"

if ([string]::Equals($BuildExeFull, $DesktopExe, [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Host ("Source and target binary are identical ({0}); skipping copy." -f $DesktopExe) -ForegroundColor Yellow
} else {
    if (Test-Path $DesktopBak) {
        Remove-Item -Force $DesktopBak -ErrorAction SilentlyContinue
    }

    $targetProcs = @(Get-CimInstance Win32_Process -Filter "Name='rust-kvm.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.ExecutablePath -and [string]::Equals([System.IO.Path]::GetFullPath($_.ExecutablePath), $DesktopExe, [System.StringComparison]::OrdinalIgnoreCase) })
    if ($targetProcs.Count -gt 0) {
        Write-Host ("Closing {0} running Desktop rust-kvm.exe process(es) under {1}..." -f $targetProcs.Count, $DesktopDirFull)
        foreach ($p in $targetProcs) {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
        }
        Start-Sleep -Milliseconds 500
    }

    $copyOk = $false
    try {
        Copy-Item -Force $BuildExeFull $DesktopExe
        $copyOk = $true
    } catch {
        $copyOk = $false
    }

    if ($copyOk) {
        $dstInfo = Get-Item $DesktopExe
        Write-Host ("Desktop updated: {0} | Size: {1} | Version: {2}" -f $dstInfo.FullName, $dstInfo.Length, $dstInfo.VersionInfo.FileVersion) -ForegroundColor Green
    } else {
        Write-Warning ("Target binary {0} remained locked. Using NTFS rename swap..." -f $DesktopExe)
        if (Test-Path $DesktopExe) {
            if (Test-Path $DesktopBak) {
                $DesktopBak = Join-Path $DesktopDirFull ("rust-kvm.old." + (Get-Date -Format "HHmmss") + ".exe")
            }
            Move-Item -Force $DesktopExe $DesktopBak
        }
        Copy-Item -Force $BuildExeFull $DesktopExe
        $dstInfo = Get-Item $DesktopExe
        Write-Host ("Desktop binary replaced on disk: {0} | Size: {1} | Version: {2}" -f $dstInfo.FullName, $dstInfo.Length, $dstInfo.VersionInfo.FileVersion) -ForegroundColor Yellow
    }
}

# ---------------------------------------------------------------------------
# Laptop deployment -> <Laptop Desktop>\rust-kvm.exe via SSH/SCP (optional)
# ---------------------------------------------------------------------------
if (-not [string]::IsNullOrWhiteSpace($LaptopHost)) {
Write-Host "`n[3/3] Deploying to Laptop Desktop ($LaptopHost)..." -ForegroundColor Cyan

$preScript = @'
$desk = [Environment]::GetFolderPath('Desktop')
Write-Output ("DESKTOP_PATH=" + $desk)
$hadGui = (@(Get-CimInstance Win32_Process -Filter "Name='rust-kvm.exe'" | Where-Object { $_.CommandLine -notlike "*--service-host*" -and $_.CommandLine -notlike "*--system-*" }).Count -gt 0)
Write-Output ("GUI_WAS_RUNNING=" + $hadGui)
$svc = Get-Service RustKVMService -ErrorAction SilentlyContinue
$wasRunning = $false
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        $wasRunning = $true
        sc.exe stop RustKVMService | Out-Null
        for ($i = 0; $i -lt 25; $i++) {
            Start-Sleep -Milliseconds 300
            $svc.Refresh()
            if ($svc.Status -eq 'Stopped') { break }
        }
    }
}
Write-Output ("SVC_WAS_RUNNING=" + $wasRunning)
$null = & taskkill /F /IM rust-kvm.exe 2>&1
for ($i = 0; $i -lt 10; $i++) {
    Start-Sleep -Milliseconds 300
    if (@(Get-Process rust-kvm -ErrorAction SilentlyContinue).Count -eq 0) { break }
}
$rem = @(Get-Process rust-kvm -ErrorAction SilentlyContinue).Count
Write-Output ("REMAINING_PROCS=" + $rem)
'@
$sshOpts = @("-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "-o", "BatchMode=yes")
$b64Pre = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($preScript))
$preOut = & ssh @sshOpts $LaptopHost "powershell -NoProfile -EncodedCommand $b64Pre"
if ($LASTEXITCODE -ne 0) { throw "SSH pre-stop failed on $LaptopHost" }

$laptopDesktop = ($preOut | Where-Object { $_ -like "DESKTOP_PATH=*" } | Select-Object -First 1) -replace "^DESKTOP_PATH=", ""
$svcWasRunning = (($preOut | Where-Object { $_ -like "SVC_WAS_RUNNING=*" } | Select-Object -First 1) -replace "^SVC_WAS_RUNNING=", "") -eq "True"
$guiWasRunning = (($preOut | Where-Object { $_ -like "GUI_WAS_RUNNING=*" } | Select-Object -First 1) -replace "^GUI_WAS_RUNNING=", "") -eq "True"
$remLaptop = ($preOut | Where-Object { $_ -like "REMAINING_PROCS=*" } | Select-Object -First 1) -replace "^REMAINING_PROCS=", ""

if (-not $laptopDesktop) { throw "Failed to determine Laptop Desktop path" }
if ($remLaptop -ne "0") { throw "Laptop still has $remLaptop rust-kvm.exe process(es) running" }

$localSha256 = (Get-FileHash -Algorithm SHA256 $BuildExeFull).Hash.ToLower()
$scpRemoteTmp = ($laptopDesktop -replace "\\", "/") + "/rust-kvm.new.exe"
Write-Host ("Uploading staged binary to {0}:{1}..." -f $LaptopHost, $scpRemoteTmp)
$scpOk = $false
for ($try = 1; $try -le 3; $try++) {
    & scp @sshOpts $BuildExeFull ("{0}:{1}" -f $LaptopHost, $scpRemoteTmp)
    if ($LASTEXITCODE -eq 0) {
        $scpOk = $true
        break
    }
    Write-Warning "SCP attempt $try failed (code $LASTEXITCODE), retrying in 700ms..."
    Start-Sleep -Milliseconds 700
}
if (-not $scpOk) { throw "SCP upload to $LaptopHost failed after 3 attempts" }

$restartFlag = if ($svcWasRunning) { '$true' } else { '$false' }
$relaunchGuiFlag = if ($guiWasRunning -or $LaunchDesktop) { '$true' } else { '$false' }
$postScript = @"
`$exe = Join-Path "$laptopDesktop" "rust-kvm.exe"
`$tmp = Join-Path "$laptopDesktop" "rust-kvm.new.exe"
`$bak = Join-Path "$laptopDesktop" "rust-kvm.prev.exe"
`$gotHash = (Get-FileHash -Algorithm SHA256 `$tmp).Hash.ToLower()
if (`$gotHash -ne "$localSha256") {
    Remove-Item -Force `$tmp -ErrorAction SilentlyContinue
    throw "Uploaded SHA-256 mismatch on remote laptop"
}
if (Test-Path `$exe) { Copy-Item -Force `$exe `$bak }
try {
    Move-Item -Force `$tmp `$exe
} catch {
    if (Test-Path `$bak) { Copy-Item -Force `$bak `$exe -ErrorAction SilentlyContinue }
    throw
}
`$f = Get-Item `$exe
Write-Output ("LAPTOP_FILE=" + `$f.FullName + " SIZE=" + `$f.Length + " VER=" + `$f.VersionInfo.FileVersion)
if ($restartFlag) {
    sc.exe start RustKVMService | Out-Null
    `$svcRunning = `$false
    for (`$i = 0; `$i -lt 20; `$i++) {
        Start-Sleep -Milliseconds 400
        `$svc = Get-Service RustKVMService -ErrorAction SilentlyContinue
        if (`$svc -and `$svc.Status -eq 'Running') { `$svcRunning = `$true; break }
    }
    if (-not `$svcRunning) { throw "RustKVMService did not reach Running state" }
    Write-Output "LAPTOP_SVC=Running"
}
if ($relaunchGuiFlag) {
    `$taskName = "RustKVMLaunchOnce_" + [Guid]::NewGuid().ToString("N").Substring(0, 8)
    `$action = New-ScheduledTaskAction -Execute `$exe -Argument "--gui" -WorkingDirectory "$laptopDesktop"
    `$principal = New-ScheduledTaskPrincipal -UserId "`$env:USERDOMAIN\`$env:USERNAME" -LogonType Interactive -RunLevel Limited
    `$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    try {
        Register-ScheduledTask -TaskName `$taskName -Action `$action -Principal `$principal -Settings `$settings -Force | Out-Null
        Start-ScheduledTask -TaskName `$taskName
        Start-Sleep -Seconds 2
    } finally {
        Unregister-ScheduledTask -TaskName `$taskName -Confirm:`$false -ErrorAction SilentlyContinue
    }
    Write-Output "LAPTOP_GUI=Launched"
}
"@
$b64Post = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($postScript))
$postOut = & ssh @sshOpts $LaptopHost "powershell -NoProfile -EncodedCommand $b64Post"
if ($LASTEXITCODE -ne 0) { throw "SSH post-verify failed on $LaptopHost" }

$postOut | Where-Object { $_ -like "LAPTOP_*" } | ForEach-Object { Write-Host $_ -ForegroundColor Green }
} else {
    Write-Host "`n[3/3] Skipped remote laptop deploy (pass -LaptopHost <ssh-alias> or set `$env:RUSTKVM_LAPTOP_HOST)." -ForegroundColor Yellow
}

if ($UpdateStartupTask) {
    $existingTask = Get-ScheduledTask -TaskName "RustKVM" -ErrorAction SilentlyContinue
    if ($existingTask) {
        $curExec = $existingTask.Actions[0].Execute
        $curWd = $existingTask.Actions[0].WorkingDirectory
        if (($curExec -ne $DesktopExe) -or ($curWd -ne $DesktopDirFull)) {
            $act = New-ScheduledTaskAction -Execute $DesktopExe -Argument "--startup" -WorkingDirectory $DesktopDirFull
            Set-ScheduledTask -TaskName "RustKVM" -Action $act | Out-Null
            Write-Host ("Updated Scheduled Task 'RustKVM' -> {0} [wd={1}]" -f $DesktopExe, $DesktopDirFull) -ForegroundColor Cyan
        }
    }
}

# Launch Desktop AFTER Laptop has finished restarting so Desktop never receives a stale 10054 disconnect!
if ($LaunchDesktop) {
    $taskName = "RustKVMLaunchOnce_" + [Guid]::NewGuid().ToString("N").Substring(0, 8)
    $launchAct = New-ScheduledTaskAction -Execute $DesktopExe -Argument "--gui" -WorkingDirectory $DesktopDirFull
    $launchPrin = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    $launchSet = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    try {
        Register-ScheduledTask -TaskName $taskName -Action $launchAct -Principal $launchPrin -Settings $launchSet -Force | Out-Null
        Start-ScheduledTask -TaskName $taskName
        Start-Sleep -Seconds 2
    } finally {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    }
    Write-Host ("Desktop rust-kvm.exe relaunched on interactive desktop from {0}." -f $DesktopExe) -ForegroundColor Green
}

Write-Host "`nDeploy complete." -ForegroundColor Green
