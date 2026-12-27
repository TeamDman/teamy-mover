param(
    [switch]$Sign,
    [switch]$SignScripts
)

$ErrorActionPreference = 'Stop'

$brokerCmd = $null
if ($Sign -or $SignScripts) {
    $brokerCmd = Get-Command teamy-broker -ErrorAction SilentlyContinue
    if (-not $brokerCmd) {
        Write-Error "teamy-broker was not found on PATH. Install teamy-broker or omit -Sign / -SignScripts for standalone unsigned builds."
        exit 1
    }
}

cargo install --path $PSScriptRoot --locked --force
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

if ($Sign) {
    $cargoRoot = if (-not [string]::IsNullOrWhiteSpace($env:CARGO_INSTALL_ROOT)) {
        $env:CARGO_INSTALL_ROOT
    } elseif (-not [string]::IsNullOrWhiteSpace($env:CARGO_HOME)) {
        $env:CARGO_HOME
    } else {
        Join-Path ([Environment]::GetFolderPath('UserProfile')) '.cargo'
    }
    $installedExe = Join-Path (Join-Path $cargoRoot 'bin') 'teamy-mover.exe'
    if (-not (Test-Path -LiteralPath $installedExe -PathType Leaf)) {
        $installedExe = (Get-Command teamy-mover -ErrorAction Stop).Source
    }

    & $brokerCmd.Source sign `
        $installedExe `
        --tier app-code-signing `
        --target-app teamy-mover `
        --purpose "Sign teamy-mover binary" `
        --requesting-app teamy-mover-install
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

if ($SignScripts) {
    & $brokerCmd.Source sign `
        $PSCommandPath `
        --tier app-code-signing `
        --target-app teamy-mover-scripts `
        --purpose "Sign teamy-mover PowerShell script" `
        --requesting-app teamy-mover-install
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}
