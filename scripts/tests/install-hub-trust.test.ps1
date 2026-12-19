# Unit tests for hub CA trust handling in install.ps1.
$ErrorActionPreference = "Stop"

$installerPath = Join-Path (Split-Path $PSScriptRoot -Parent) "install.ps1"
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors) { throw "install.ps1 did not parse: $($parseErrors[0].Message)" }

function Get-InstallerFunction([string]$Name) {
    $functionAst = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $Name
    }, $true)
    if (-not $functionAst) { throw "Could not find installer function $Name" }
    if ($functionAst.Body.ParamBlock) {
        $functionScript = $functionAst.Body.GetScriptBlock()
    }
    else {
        $parameters = @($functionAst.Parameters | ForEach-Object { $_.Extent.Text })
        $parameterBlock = "param($($parameters -join ', '))"
        $body = $functionAst.Body.Extent.Text
        $bodyContent = $body.Substring(1, $body.Length - 2)
        $functionScript = [scriptblock]::Create("$parameterBlock`n$bodyContent")
    }
    Set-Item -Path "Function:script:$Name" -Value $functionScript
}

Get-InstallerFunction "Log"
Get-InstallerFunction "Fail"
Get-InstallerFunction "Test-IsCertificateTrustError"
Get-InstallerFunction "Ensure-HubTrust"

function Assert($Condition, [string]$Message) {
    if (-not $Condition) { throw "ASSERTION FAILED: $Message" }
}

$testRoot = Join-Path $env:TEMP ("huginn-install-hub-trust-test-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
$global:HubCaFile = Join-Path $testRoot "hub-ca.crt"
$global:HUB_URL = "https://hub.example.test"
$global:CaSha256 = ""
$global:HubCaFetchCalls = 0
$global:HubHealthException = $null
$global:HubHealthCheck = { }

function global:Invoke-WebRequest {
    param([string]$Uri, [switch]$UseBasicParsing, [int]$TimeoutSec, [string]$OutFile, [switch]$SkipCertificateCheck)
    if ($Uri -like "*/healthz") {
        & $global:HubHealthCheck
        return
    }
    throw "unexpected Invoke-WebRequest URI in test: $Uri"
}

function global:Invoke-WebRequestAllowUntrustedCertificate {
    param([hashtable]$RequestParameters)
    $global:HubCaFetchCalls++
    throw [System.IO.IOException]::new("mock CA fetch")
}

function Invoke-HubTrustScenario {
    param($HealthException = $null, [switch]$Success)
    if ($Success) {
        $global:HubHealthCheck = { }
    }
    else {
        $global:HubHealthException = $HealthException
        $global:HubHealthCheck = { throw $global:HubHealthException }
    }
    $global:HubCaFetchCalls = 0
    $failure = $null
    try { Ensure-HubTrust } catch { $failure = $_.Exception.Message }
    return [pscustomobject]@{ Failure = $failure; CaFetchCalls = $global:HubCaFetchCalls }
}

try {
    $auth = [System.Security.Authentication.AuthenticationException]::new("certificate validation failed")
    $winPsTrust = [System.Net.WebException]::new("certificate failed", $auth, [System.Net.WebExceptionStatus]::TrustFailure, $null)
    $ps7Trust = [System.Net.Http.HttpRequestException]::new("health check failed", $auth)

    # Direct classifier checks: both PowerShell 5.1 and 7 shapes, ErrorRecord and Exception.
    Assert (Test-IsCertificateTrustError $winPsTrust) "Windows PowerShell 5.1 trust failure should be recognized"
    Assert (Test-IsCertificateTrustError ([System.Management.Automation.ErrorRecord]::new($winPsTrust, "hubTrust", [System.Management.Automation.ErrorCategory]::NotSpecified, $null))) "ErrorRecord wrapping a WebException trust failure should be recognized"
    Assert (Test-IsCertificateTrustError $ps7Trust) "PowerShell 7 AuthenticationException inner exception should be recognized"
    Assert (Test-IsCertificateTrustError ([System.Management.Automation.ErrorRecord]::new($ps7Trust, "hubTrust", [System.Management.Automation.ErrorCategory]::NotSpecified, $null))) "ErrorRecord wrapping HttpRequestException with AuthenticationException should be recognized"

    $brokenTls = [System.Net.Http.HttpRequestException]::new("connection reset", [System.IO.IOException]::new("transport closed"))
    Assert (-not (Test-IsCertificateTrustError $brokenTls)) "a broken TLS connection without AuthenticationException is not a trust error"
    Assert (-not (Test-IsCertificateTrustError ([System.IO.IOException]::new("connection reset")))) "a bare IOException is not a trust error"

    # Non-trust failures must not fetch the CA, and must fail the installer.
    $nonTrust = @(
        @{ Name = "timeout"; Error = [System.Net.WebException]::new("timeout", [System.Net.WebExceptionStatus]::Timeout) },
        @{ Name = "503"; Error = [System.Exception]::new("503 Service Unavailable") },
        @{ Name = "DNS"; Error = [System.Net.WebException]::new("name resolution failed", [System.Net.WebExceptionStatus]::NameResolutionFailure) }
    )
    foreach ($case in $nonTrust) {
        $result = Invoke-HubTrustScenario -HealthException $case.Error
        Assert ($result.CaFetchCalls -eq 0) "$($case.Name) must not fetch the hub CA"
        Assert ([bool]$result.Failure) "$($case.Name) must fail the installer"
        Assert ($result.Failure -like "*not a certificate trust error, so the CA is not fetched*") "$($case.Name) failure should explain the CA was not fetched (got: $($result.Failure))"
    }

    # Certificate trust failures trigger the CA fetch (both exception shapes).
    foreach ($trustCase in @(
        @{ Name = "PowerShell 5.1"; Error = $winPsTrust },
        @{ Name = "PowerShell 7"; Error = $ps7Trust }
    )) {
        $result = Invoke-HubTrustScenario -HealthException $trustCase.Error
        Assert ($result.CaFetchCalls -eq 1) "$($trustCase.Name) trust failure must fetch the hub CA"
        Assert ($result.Failure -like "*could not fetch the hub CA*") "$($trustCase.Name) should proceed to the CA fetch (got: $($result.Failure))"
    }

    # A successful health check does nothing.
    $result = Invoke-HubTrustScenario -Success
    Assert ($result.CaFetchCalls -eq 0) "a successful health check must not fetch the CA"
    Assert (-not $result.Failure) "a successful health check must not fail ($($result.Failure))"

    Write-Host "PASS: hub CA trust tests"
}
finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
