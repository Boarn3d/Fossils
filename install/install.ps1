# Fossils user-level installer for Windows (PowerShell 5.1+ / PowerShell 7+).
#
# What this script does:
#   1. Checks prerequisites in PATH: Git, OpenSSH 8.1+ (ssh-keygen -Y), and optional age.
#   2. Checks for uv; if missing, asks once before downloading and running the official
#      uv installer from https://astral.sh/uv/install.ps1 for the current user.
#   3. Checks for existing installations (re-validates uv installs; refuses to overwrite conflicts).
#   4. Runs `uv tool install --python 3.12 --managed-python fossils` and `uv tool update-shell`.
#   5. Verifies the installed binary directly from `uv tool dir --bin` and checks PATH shadowing.

$ErrorActionPreference = "Stop"
$script:UvInstallerUrl = "https://astral.sh/uv/install.ps1"
$script:ReinstallCmd = "uv tool install --reinstall --python 3.12 --managed-python fossils"

function Invoke-CaptureNative {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $FilePath @Arguments 2>&1
        $exitCode = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
    } catch {
        return [PSCustomObject]@{
            ExitCode = 1
            Stdout   = ""
            Stderr   = $_.Exception.Message
        }
    } finally {
        $ErrorActionPreference = $prevPref
    }
    $stdoutLines = New-Object System.Collections.Generic.List[string]
    $stderrLines = New-Object System.Collections.Generic.List[string]
    foreach ($item in $output) {
        if ($item -is [System.Management.Automation.ErrorRecord]) {
            $stderrLines.Add($item.ToString())
        } elseif ($null -ne $item) {
            $stdoutLines.Add($item.ToString())
        }
    }
    return [PSCustomObject]@{
        ExitCode = $exitCode
        Stdout   = ($stdoutLines -join "`n")
        Stderr   = ($stderrLines -join "`n")
    }
}

function Invoke-LiveNative {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        # Pipe stdout to Out-Host so command output never pollutes this function's return value.
        & $FilePath @Arguments | Out-Host
        $exitCode = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
    } catch {
        Write-Host $_.Exception.Message
        return 1
    } finally {
        $ErrorActionPreference = $prevPref
    }
    return $exitCode
}

function Get-AppPath {
    param([Parameter(Mandatory = $true)][string]$Name)
    $cmd = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    return $null
}

function Test-SshKeygenSupportsY {
    param([Parameter(Mandatory = $true)][string]$SshKeygenPath)
    $res = Invoke-CaptureNative -FilePath $SshKeygenPath -Arguments @("-?")
    $combined = $res.Stdout + "`n" + $res.Stderr
    return ($combined -like "*-Y sign*") -and ($combined -like "*-Y verify*")
}

function Find-GitBundledSshKeygen {
    param([string]$GitPath)
    if (-not $GitPath) { return $null }
    $execRes = Invoke-CaptureNative -FilePath $GitPath -Arguments @("--exec-path")
    if ($execRes.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($execRes.Stdout)) {
        return $null
    }
    $dir = ($execRes.Stdout -split "`r?`n" | Select-Object -First 1).Trim()
    for ($i = 0; $i -lt 4; $i++) {
        if ([string]::IsNullOrWhiteSpace($dir)) { break }
        $candidate = Join-Path $dir "usr\bin\ssh-keygen.exe"
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            if (Test-SshKeygenSupportsY -SshKeygenPath $candidate) {
                return $candidate
            }
        }
        $parent = Split-Path -Parent $dir
        if ($parent -eq $dir) { break }
        $dir = $parent
    }
    return $null
}

function Find-Uv {
    $fromPath = Get-AppPath "uv"
    if ($fromPath) { return $fromPath }

    $candidates = @()
    if ($env:UV_INSTALL_DIR) { $candidates += (Join-Path $env:UV_INSTALL_DIR "uv.exe") }
    if ($env:XDG_BIN_HOME)   { $candidates += (Join-Path $env:XDG_BIN_HOME "uv.exe") }
    if ($env:USERPROFILE) {
        $candidates += (Join-Path $env:USERPROFILE ".local\bin\uv.exe")
        $candidates += (Join-Path $env:USERPROFILE ".cargo\bin\uv.exe")
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    return $null
}

function Get-VerifiedUvVersion {
    param([Parameter(Mandatory = $true)][string]$UvPath)
    $res = Invoke-CaptureNative -FilePath $UvPath -Arguments @("--version")
    $line = ($res.Stdout -split "`r?`n" | Select-Object -First 1).Trim()
    if ($res.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($line)) {
        return $null
    }
    return $line
}

function Test-InteractiveConsole {
    try {
        return [Environment]::UserInteractive -and (-not [Console]::IsInputRedirected)
    } catch {
        return $false
    }
}

function Resolve-RealPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    try {
        $current = [System.IO.Path]::GetFullPath($Path)
        for ($i = 0; $i -lt 16; $i++) {
            if (-not (Test-Path -LiteralPath $current)) { break }
            $item = Get-Item -LiteralPath $current -Force -ErrorAction SilentlyContinue
            if (-not $item -or -not $item.LinkType) { break }
            $target = $item.Target
            if ($target -is [System.Array]) { $target = $target[0] }
            if ([string]::IsNullOrWhiteSpace($target)) { break }
            if (-not [System.IO.Path]::IsPathRooted($target)) {
                $target = Join-Path (Split-Path -Parent $current) $target
            }
            $current = [System.IO.Path]::GetFullPath($target)
        }
        return $current
    } catch {
        return $null
    }
}

function Test-SameFullPath {
    param([string]$PathA, [string]$PathB)
    $realA = Resolve-RealPath $PathA
    $realB = Resolve-RealPath $PathB
    if (-not $realA -or -not $realB) { return $false }
    return $realA -ieq $realB
}

function Get-UvInstalledFossils {
    param([Parameter(Mandatory = $true)][string]$UvBin)
    $res = Invoke-CaptureNative -FilePath $UvBin -Arguments @("tool", "list", "--show-paths", "--color", "never")
    if ($res.ExitCode -ne 0) {
        Write-Host "Error: failed to query installed uv tools via ``uv tool list --show-paths``."
        if (-not [string]::IsNullOrWhiteSpace($res.Stderr)) {
            Write-Host $res.Stderr
        }
        return [PSCustomObject]@{ Ok = $false; Label = $null; Entrypoint = $null }
    }
    $label = $null
    $entrypoint = $null
    $inPkg = $false
    foreach ($line in ($res.Stdout -split "`r?`n")) {
        if ($line -match '^fossils\s+') {
            $label = $line.Trim()
            $inPkg = $true
            continue
        }
        if ($inPkg) {
            if ($line -match '^[^\s-]') { break }
            if ($line -match '^\s*-\s+fossils(?:\.exe)?\s+\((.+)\)\s*$') {
                $entrypoint = $Matches[1].Trim()
                break
            }
        }
    }
    return [PSCustomObject]@{ Ok = $true; Label = $label; Entrypoint = $entrypoint }
}

function Test-Requirements {
    $missingReq = $false
    $gitMissing = $false
    $sshIssue = ""
    $uvBroken = $false

    $gitBin = Get-AppPath "git"
    if ($gitBin) {
        Write-Host "  [OK] Git ($gitBin)"
    } else {
        Write-Host "  [!!] Git not found"
        $missingReq = $true
        $gitMissing = $true
    }

    $sshKeygenBin = Get-AppPath "ssh-keygen"
    if ($sshKeygenBin) {
        if (Test-SshKeygenSupportsY -SshKeygenPath $sshKeygenBin) {
            Write-Host "  [OK] OpenSSH ($sshKeygenBin)"
        } else {
            Write-Host "  [!!] OpenSSH too old ($sshKeygenBin does not support -Y sign/verify; OpenSSH 8.1+ required)"
            $missingReq = $true
            $sshIssue = "old"
        }
    } else {
        Write-Host "  [!!] OpenSSH (ssh-keygen) not found"
        $missingReq = $true
        $sshIssue = "missing"
    }

    $ageBin = Get-AppPath "age"
    if ($ageBin) {
        Write-Host "  [OK] age ($ageBin)"
    } else {
        Write-Host "  [--] age (optional, required for encrypted sync)"
    }

    $uvBin = Find-Uv
    if ($uvBin) {
        $uvVer = Get-VerifiedUvVersion -UvPath $uvBin
        if ($uvVer) {
            Write-Host "  [OK] $uvVer ($uvBin)"
        } else {
            Write-Host "  [!!] uv at $uvBin failed to run ``--version``"
            $missingReq = $true
            $uvBroken = $true
        }
    } else {
        Write-Host "  [!!] uv not found"
    }

    if ($missingReq) {
        Write-Host ""
        Write-Host "Prerequisite check failed:"
        if ($gitMissing) {
            Write-Host "  - Install Git for Windows (https://git-scm.com/download/win) and ensure ``git`` is in PATH."
        }
        if ($sshIssue) {
            if ($sshIssue -eq "missing") {
                Write-Host "  - Install or enable OpenSSH Client 8.1+ and ensure ``ssh-keygen`` is in PATH."
            } else {
                Write-Host "  - Upgrade OpenSSH Client to 8.1+ (e.g. via Windows Update or ``winget install Microsoft.OpenSSH.Beta``)."
            }
            $gitSshKeygen = Find-GitBundledSshKeygen -GitPath $gitBin
            if ($gitSshKeygen) {
                $gitUsrBin = Split-Path -Parent $gitSshKeygen
                Write-Host "  - Note: Git for Windows already bundles a compatible ssh-keygen at:"
                Write-Host "      $gitSshKeygen"
                Write-Host "    You can update Windows OpenSSH Client, or add ``$gitUsrBin`` ahead of older OpenSSH in your user PATH."
            }
        }
        if ($uvBroken) {
            Write-Host "  - Fix or reinstall the broken ``uv`` binary at $uvBin."
        }
        Write-Host ""
        Write-Host "Please resolve the issue(s) above, reopen your terminal, and run this installer again."
        return [PSCustomObject]@{ Ok = $false; UvBin = $null }
    }

    return [PSCustomObject]@{ Ok = $true; UvBin = $uvBin }
}

function Install-Uv {
    Write-Host ""
    Write-Host "Fossils uses uv to manage its own isolated Python 3.12 environment."
    Write-Host "Your existing Python environments will remain untouched."
    Write-Host "If you agree, this script will download and run the official uv installer from:"
    Write-Host "  $script:UvInstallerUrl"
    Write-Host ""

    if (-not (Test-InteractiveConsole)) {
        Write-Host "Non-interactive shell detected; refusing to download uv without confirmation."
        Write-Host ""
        Write-Host "Please install uv first (see https://docs.astral.sh/uv/getting-started/installation/)"
        Write-Host "and then run:"
        Write-Host ""
        Write-Host "  uv tool install --python 3.12 --managed-python fossils"
        return $null
    }

    $answer = Read-Host "Install uv for the current user? [y/N]"
    if ($null -eq $answer) { $answer = "" }
    if ($answer.Trim() -notmatch '^(y|yes)$') {
        Write-Host ""
        Write-Host "Installation cancelled."
        Write-Host ""
        Write-Host "Please install uv or activate an environment where uv is available,"
        Write-Host "then run this installer again."
        return $null
    }

    Write-Host ""
    Write-Host "Installing uv..."
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {
        # Best-effort for PowerShell 5.1; PowerShell 7+ negotiates TLS automatically.
    }

    $tmpInstaller = Join-Path ([System.IO.Path]::GetTempPath()) ("fossils-uv-install-" + [guid]::NewGuid().ToString("N") + ".ps1")
    try {
        try {
            $installerScript = Invoke-RestMethod -Uri $script:UvInstallerUrl
        } catch {
            Write-Host "Error: failed to download $($script:UvInstallerUrl): $_"
            return $null
        }
        if ([string]::IsNullOrWhiteSpace($installerScript)) {
            Write-Host "Error: downloaded uv installer script is empty."
            return $null
        }
        [System.IO.File]::WriteAllText($tmpInstaller, $installerScript, [System.Text.UTF8Encoding]::new($false))

        # Run in an isolated child PowerShell process so its variables and `exit` cannot affect this script.
        $shellExe = (Get-Process -Id $PID).Path
        $uvInstallRc = Invoke-LiveNative -FilePath $shellExe -Arguments @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $tmpInstaller)
        if ($uvInstallRc -ne 0) {
            Write-Host "Error: uv installation failed (exit code $uvInstallRc)."
            return $null
        }
    } finally {
        if (Test-Path -LiteralPath $tmpInstaller) {
            Remove-Item -LiteralPath $tmpInstaller -Force -ErrorAction SilentlyContinue
        }
    }

    $uvBin = Find-Uv
    if (-not $uvBin) {
        Write-Host "Error: uv installer finished, but ``uv.exe`` could not be located."
        Write-Host "Open a new terminal, verify ``uv --version``, and run this installer again."
        return $null
    }

    $uvVer = Get-VerifiedUvVersion -UvPath $uvBin
    if (-not $uvVer) {
        Write-Host "Error: failed to verify uv at $uvBin."
        return $null
    }
    Write-Host "  [OK] $uvVer ($uvBin)"
    return $uvBin
}

function Test-NoConflict {
    param([Parameter(Mandatory = $true)][string]$TargetFossils)
    $conflict = Get-AppPath "fossils"
    if (-not $conflict -and (Test-Path -LiteralPath $TargetFossils)) {
        $conflict = $TargetFossils
    }
    if ($conflict) {
        Write-Host ""
        Write-Host "Found an existing ``fossils`` command or file not managed by this uv installation:"
        Write-Host "  $conflict"
        Write-Host ""
        Write-Host "Leaving it untouched to avoid overwriting or PATH conflicts."
        Write-Host "Remove or uninstall it first if you want uv to manage Fossils."
        return $false
    }
    return $true
}

function Test-Installation {
    param(
        [Parameter(Mandatory = $true)][string]$ToolBinDir,
        [Parameter(Mandatory = $true)][string]$TargetFossils,
        [Parameter(Mandatory = $true)][string]$Mode,
        [string]$ExistingLabel = "",
        [string]$RecordedEntrypoint = "",
        [bool]$ShellUpdated = $true
    )

    if ($Mode -eq "existing") {
        if ([string]::IsNullOrWhiteSpace($RecordedEntrypoint)) {
            Write-Host ""
            Write-Host "Error: uv lists fossils as installed, but no ``fossils`` executable path was recorded."
            Write-Host ""
            Write-Host "To repair the uv installation, run:"
            Write-Host ""
            Write-Host "  $script:ReinstallCmd"
            return 1
        }
        if (-not (Test-SameFullPath -PathA $RecordedEntrypoint -PathB $TargetFossils)) {
            Write-Host ""
            Write-Host "Error: uv recorded the ``fossils`` executable at a different location than ``uv tool dir --bin``:"
            Write-Host "  uv recorded:     $RecordedEntrypoint"
            Write-Host "  current bin dir: $TargetFossils"
            Write-Host ""
            Write-Host "Check UV_TOOL_BIN_DIR or repair the installation with:"
            Write-Host ""
            Write-Host "  $script:ReinstallCmd"
            return 1
        }
    }

    if (-not (Test-Path -LiteralPath $TargetFossils -PathType Leaf)) {
        Write-Host ""
        Write-Host "Error: Fossils command is missing at:"
        Write-Host "  $TargetFossils"
        Write-Host ""
        Write-Host "To repair the uv installation, run:"
        Write-Host ""
        Write-Host "  $script:ReinstallCmd"
        return 1
    }

    $verifyRes = Invoke-CaptureNative -FilePath $TargetFossils -Arguments @("--version")
    $installedVer = ($verifyRes.Stdout -split "`r?`n" | Select-Object -First 1).Trim()
    if ($verifyRes.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($installedVer)) {
        Write-Host ""
        Write-Host "Error: Fossils command at $TargetFossils failed to run ``--version``."
        Write-Host ""
        Write-Host "To repair the uv installation, run:"
        Write-Host ""
        Write-Host "  $script:ReinstallCmd"
        return 1
    }

    Write-Host ""
    Write-Host "  [OK] $installedVer ($TargetFossils)"

    $pathFossils = Get-AppPath "fossils"
    if ($pathFossils -and (-not (Test-SameFullPath -PathA $pathFossils -PathB $TargetFossils))) {
        Write-Host ""
        Write-Host "Error: ``fossils`` in your current PATH resolves to a different location:"
        Write-Host "  PATH resolves to: $pathFossils"
        Write-Host "  uv installed at:  $TargetFossils"
        Write-Host ""
        Write-Host "Remove the conflicting command or place ``$ToolBinDir`` earlier in your PATH."
        return 1
    }

    if ($Mode -eq "existing") {
        Write-Host ""
        Write-Host "Fossils is already installed via uv ($ExistingLabel)."
        if (-not $pathFossils) {
            Write-Host ""
            Write-Host "Note: ``$ToolBinDir`` is not yet in your current PATH."
            Write-Host "Run ``uv tool update-shell`` and open a new terminal (or add ``$ToolBinDir`` to PATH)."
        }
        Write-Host ""
        Write-Host "To upgrade to the latest release, run:"
        Write-Host ""
        Write-Host "  uv tool upgrade fossils"
        return 0
    }

    Write-Host ""
    Write-Host "Installation complete."
    Write-Host ""
    if ($pathFossils) {
        Write-Host "Verify the installation with:"
        Write-Host ""
        Write-Host "  fossils --version"
    } else {
        if (-not $ShellUpdated) {
            Write-Host "Add this directory to your user PATH:"
            Write-Host ""
            Write-Host "  $ToolBinDir"
            Write-Host ""
        }
        Write-Host "Open a new terminal and run:"
        Write-Host ""
        Write-Host "  fossils --version"
    }

    Write-Host ""
    Write-Host "To get started, enter a Git repository and run:"
    Write-Host ""
    Write-Host "  fossils init"
    return 0
}

function Invoke-FossilsInstaller {
    Write-Host "Fossils Installer"
    Write-Host ""
    Write-Host "What this script will do:"
    Write-Host "  - Check local prerequisites: Git, OpenSSH 8.1+ (ssh-keygen -Y), and optional age"
    Write-Host "  - Check for uv; if missing, ask before downloading the official uv installer from:"
    Write-Host "    $script:UvInstallerUrl"
    Write-Host "  - Use uv to download a uv-managed Python 3.12 and install Fossils from PyPI"
    Write-Host "  - Register the ``fossils`` command for the current user (no admin rights; leaves existing Python untouched)"
    Write-Host ""
    Write-Host "Checking requirements..."
    Write-Host ""

    $req = Test-Requirements
    if (-not $req.Ok) {
        return 1
    }

    $uvBin = $req.UvBin
    if (-not $uvBin) {
        $uvBin = Install-Uv
        if (-not $uvBin) {
            return 1
        }
    }

    $binDirRes = Invoke-CaptureNative -FilePath $uvBin -Arguments @("tool", "dir", "--bin", "--color", "never")
    $toolBinDir = ($binDirRes.Stdout -split "`r?`n" | Select-Object -First 1).Trim()
    if ($binDirRes.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($toolBinDir)) {
        Write-Host "Error: failed to determine uv tool bin directory via ``uv tool dir --bin``."
        if (-not [string]::IsNullOrWhiteSpace($binDirRes.Stderr)) {
            Write-Host $binDirRes.Stderr
        }
        return 1
    }
    $targetFossils = Join-Path $toolBinDir "fossils.exe"

    $uvState = Get-UvInstalledFossils -UvBin $uvBin
    if (-not $uvState.Ok) {
        return 1
    }

    if ($uvState.Label) {
        return (Test-Installation -ToolBinDir $toolBinDir -TargetFossils $targetFossils -Mode "existing" -ExistingLabel $uvState.Label -RecordedEntrypoint $uvState.Entrypoint)
    }

    if (-not (Test-NoConflict -TargetFossils $targetFossils)) {
        return 1
    }

    Write-Host ""
    Write-Host "Installing Fossils (PyPI package + uv-managed Python 3.12)..."
    $installRc = Invoke-LiveNative -FilePath $uvBin -Arguments @("tool", "install", "--python", "3.12", "--managed-python", "fossils")
    if ($installRc -ne 0) {
        Write-Host ""
        Write-Host "Error: failed to install Fossils via uv."
        Write-Host "If managed Python download failed, install Python 3.12+ and run:"
        Write-Host "  uv tool install --python 3.12 fossils"
        return 1
    }

    $shellUpdated = $true
    $shellRc = Invoke-LiveNative -FilePath $uvBin -Arguments @("tool", "update-shell")
    if ($shellRc -ne 0) {
        $shellUpdated = $false
        Write-Host "Note: ``uv tool update-shell`` did not update your user PATH automatically."
    }

    return (Test-Installation -ToolBinDir $toolBinDir -TargetFossils $targetFossils -Mode "installed" -ShellUpdated $shellUpdated)
}

$script:ExitCode = Invoke-FossilsInstaller
if ($PSCommandPath) {
    exit $script:ExitCode
}
$global:LASTEXITCODE = $script:ExitCode
return
