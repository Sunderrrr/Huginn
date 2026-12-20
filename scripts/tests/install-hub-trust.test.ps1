# Unit tests for hub CA trust handling in install.ps1.
$ErrorActionPreference = "Stop"

$installerPath = Join-Path (Split-Path $PSScriptRoot -Parent) "install.ps1"
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors) { throw "install.ps1 did not parse: $($parseErrors[0].Message)" }

function Get-InstallerFunction {
    param([string]$Name, [string]$AsName = "")
    if (-not $AsName) { $AsName = $Name }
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
    Set-Item -Path "Function:script:$AsName" -Value $functionScript
}

Get-InstallerFunction "Fail"
Get-InstallerFunction "Set-WorkerHubCa"
Get-InstallerFunction "Test-IsCertificateTrustError"
Get-InstallerFunction "Initialize-HubTls"
Get-InstallerFunction "Test-HubServerCertificate"
Get-InstallerFunction "New-HubHttpClient"
Get-InstallerFunction "Invoke-HubWebRequest" -AsName "Invoke-HubWebRequestReal"
Get-InstallerFunction "Ensure-HubTrust"

function Assert($Condition, [string]$Message) {
    if (-not $Condition) { throw "ASSERTION FAILED: $Message" }
}

function Get-PemDerSha256([string]$Pem) {
    $lines = @($Pem -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^-----' })
    $der = [Convert]::FromBase64String(($lines -join ''))
    return ([System.Security.Cryptography.SHA256]::Create().ComputeHash($der) |
        ForEach-Object { $_.ToString("x2") }) -join ""
}

function Assert-TlsRequestRefused {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$ServerCert,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Ca,
        [string]$Message
    )
    $testServer = [HuginnTest.LocalTlsServer]::new($ServerCert)
    try {
        $testServer.Body = [System.Text.Encoding]::UTF8.GetBytes("denied")
        $failed = $false
        try {
            $null = Invoke-HubWebRequestReal -Uri "https://localhost:$($testServer.Port)/healthz" -TimeoutSec 10 -CaCertificate $Ca
        }
        catch {
            $failed = $true
        }
        Assert $failed $Message
    }
    finally {
        $testServer.Dispose()
    }
}

function New-TestCaCertificate([string]$Subject) {
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        $Subject,
        $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign -bor
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CrlSign,
            $true))
    return $request.CreateSelfSigned(
        [DateTimeOffset]::UtcNow.AddDays(-1),
        [DateTimeOffset]::UtcNow.AddDays(1))
}

function New-TestServerCertificate {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$CaCert = $null,
        [string[]]$DnsNames = @("localhost")
    )
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        "CN=$($DnsNames[0])",
        $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    foreach ($dnsName in $DnsNames) {
        $san.AddDnsName($dnsName)
    }
    $request.CertificateExtensions.Add($san.Build())
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature -bor
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyEncipherment,
            $true))
    $eku = [System.Security.Cryptography.OidCollection]::new()
    $null = $eku.Add([System.Security.Cryptography.Oid]::new("1.3.6.1.5.5.7.3.1"))
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $false))
    # Inside the validity of the CA: .NET refuses to issue past it.
    $notBefore = [DateTimeOffset]::UtcNow.AddHours(-1)
    $notAfter = [DateTimeOffset]::UtcNow.AddHours(1)
    if ($CaCert) {
        $serial = [byte[]]::new(16)
        [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
        $serial[0] = [byte]($serial[0] -band 0x7F)
        if ($serial[0] -eq 0) { $serial[0] = 1 }
        $generated = $request.Create($CaCert, $notBefore, $notAfter, $serial)
        # An extension method in .NET: PowerShell needs the static form.
        $withKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($generated, $rsa)
    }
    else {
        $withKey = $request.CreateSelfSigned($notBefore, $notAfter)
    }
    # Re-import through a PFX: Schannel refuses ephemeral keys (CopyWithPrivateKey).
    $password = "huginn-test"
    $pfx = $withKey.Export(
        [System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx,
        $password)
    $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
    return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($pfx, $password, $flags)
}

if (-not ('HuginnTest.LocalTlsServer' -as [type])) {
    $null = Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace HuginnTest {
    public sealed class LocalTlsServer : IDisposable {
        private readonly TcpListener listener;
        private readonly X509Certificate2 certificate;
        private readonly Thread thread;
        private volatile bool stopping;
        public int Port { get; private set; }
        public byte[] Body { get; set; }

        public LocalTlsServer(X509Certificate2 cert) {
            certificate = cert;
            Body = new byte[0];
            TcpListener started;
            try {
                started = new TcpListener(IPAddress.IPv6Any, 0);
                started.Server.DualMode = true;
                started.Start();
            } catch {
                started = new TcpListener(IPAddress.Loopback, 0);
                started.Start();
            }
            listener = started;
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            thread = new Thread(Run);
            thread.IsBackground = true;
            thread.Start();
        }

        private void Run() {
            while (!stopping) {
                TcpClient client;
                try {
                    client = listener.AcceptTcpClient();
                } catch {
                    break;
                }
                ThreadPool.QueueUserWorkItem(new WaitCallback(Serve), client);
            }
        }

        private void Serve(object state) {
            TcpClient client = (TcpClient)state;
            try {
                using (SslStream ssl = new SslStream(client.GetStream(), false)) {
                    try {
                        ssl.AuthenticateAsServer(certificate, false, SslProtocols.None, false);
                        StreamReader reader = new StreamReader(ssl, Encoding.ASCII, false, 1024, true);
                        string line;
                        while (!string.IsNullOrEmpty(line = reader.ReadLine())) {
                        }
                        byte[] body = Body;
                        string head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " +
                            body.Length + "\r\nConnection: close\r\n\r\n";
                        byte[] headBytes = Encoding.ASCII.GetBytes(head);
                        ssl.Write(headBytes, 0, headBytes.Length);
                        ssl.Write(body, 0, body.Length);
                        ssl.Flush();
                    } catch {
                    }
                }
            } catch {
            } finally {
                client.Close();
            }
        }

        public void Dispose() {
            stopping = true;
            try {
                listener.Stop();
            } catch {
            }
            try {
                thread.Join(2000);
            } catch {
            }
        }
    }
}
'@
}

$global:TestCaCert = New-TestCaCertificate "CN=Huginn Test Hub CA"
$caBase64 = [Convert]::ToBase64String($global:TestCaCert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
$global:TestCaPem = "-----BEGIN CERTIFICATE-----`n$caBase64`n-----END CERTIFICATE-----`n"
$global:TestCaSha256 = ([System.Security.Cryptography.SHA256]::Create().ComputeHash($global:TestCaCert.RawData) |
    ForEach-Object { $_.ToString("x2") }) -join ""

$testRoot = Join-Path $env:TEMP ("huginn-install-hub-trust-test-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
$global:HubCaFile = Join-Path $testRoot "hub-ca.crt"
$global:HubCaValidationCert = $null
$global:HUB_URL = "https://hub.example.test"
$global:CaSha256 = ""
$global:InsecureTrustOnFirstUse = $false
$global:HubCaFetchCalls = 0
$global:PostHealthCalls = 0
$global:HubCaPayload = $global:TestCaPem
$global:HubCaFetchError = $null
$global:PostHealthError = $null
$global:ProtectedPaths = [System.Collections.Generic.List[string]]::new()
$global:LogMessages = [System.Collections.Generic.List[string]]::new()
$global:HubHealthCheck = { }

function global:Log {
    param([string]$msg)
    $global:LogMessages.Add($msg)
}

function global:Invoke-WebRequest {
    param([string]$Uri, [switch]$UseBasicParsing, [int]$TimeoutSec, [string]$OutFile, [switch]$SkipCertificateCheck)
    if ($Uri -like "*/healthz") {
        & $global:HubHealthCheck
        return
    }
    throw "unexpected Invoke-WebRequest URI in test: $Uri"
}

function global:Invoke-HubWebRequest {
    param([string]$Uri, [int]$TimeoutSec = 30, $CaCertificate = $null)
    $global:PostHealthCalls++
    if ($global:PostHealthError) { throw $global:PostHealthError }
    return [pscustomobject]@{ Content = "ok"; StatusCode = 200 }
}

function global:Invoke-WebRequestAllowUntrustedCertificate {
    param([hashtable]$RequestParameters)
    $global:HubCaFetchCalls++
    if ($global:HubCaFetchError) { throw $global:HubCaFetchError }
    [System.IO.File]::WriteAllText($RequestParameters.OutFile, $global:HubCaPayload)
}

function global:Protect-Path {
    param([string]$Path, [string]$What)
    $global:ProtectedPaths.Add($Path)
}

function Invoke-HubTrustScenario {
    param(
        $HealthException = $null,
        [switch]$Success,
        [string]$CaSha256Value = "",
        [bool]$Insecure = $false,
        [string]$CaPayload = $null,
        [string]$PostHealthError = $null,
        [string]$ExistingCa = $null
    )
    $global:HubHealthException = $HealthException
    if ($Success) {
        $global:HubHealthCheck = { }
    }
    else {
        $global:HubHealthCheck = { throw $global:HubHealthException }
    }
    $global:CaSha256 = $CaSha256Value
    $global:InsecureTrustOnFirstUse = $Insecure
    if (-not $CaPayload) {
        $global:HubCaPayload = $global:TestCaPem
    }
    else {
        $global:HubCaPayload = $CaPayload
    }
    $global:HubCaFetchError = $null
    if ($PostHealthError) {
        $global:PostHealthError = [System.Exception]::new($PostHealthError)
    }
    else {
        $global:PostHealthError = $null
    }
    $global:HubCaFetchCalls = 0
    $global:PostHealthCalls = 0
    $global:ProtectedPaths = [System.Collections.Generic.List[string]]::new()
    $global:LogMessages = [System.Collections.Generic.List[string]]::new()
    if (Test-Path -LiteralPath $global:HubCaFile) {
        Remove-Item -LiteralPath $global:HubCaFile -Force
    }
    if ($ExistingCa) {
        [System.IO.File]::WriteAllText($global:HubCaFile, $ExistingCa)
    }
    $failure = $null
    $returned = $null
    try {
        $returned = Ensure-HubTrust
    }
    catch {
        $failure = $_.Exception.Message
    }
    $exists = Test-Path -LiteralPath $global:HubCaFile
    $content = $null
    if ($exists) {
        $content = Get-Content -LiteralPath $global:HubCaFile -Raw
    }
    return [pscustomobject]@{
        Failure        = $failure
        Returned       = $returned
        CaFetchCalls   = $global:HubCaFetchCalls
        PostHealthCalls = $global:PostHealthCalls
        CaFileExists   = $exists
        CaFileContent  = $content
        ProtectedPaths = @($global:ProtectedPaths)
        LogMessages    = @($global:LogMessages)
    }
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
        $result = Invoke-HubTrustScenario -HealthException $case.Error -CaSha256Value $global:TestCaSha256
        Assert ($result.CaFetchCalls -eq 0) "$($case.Name) must not fetch the hub CA"
        Assert ([bool]$result.Failure) "$($case.Name) must fail the installer"
        Assert ($result.Failure -like "*not a certificate trust error, so the CA is not fetched*") "$($case.Name) failure should explain the CA was not fetched (got: $($result.Failure))"
    }

    # Trust failures without a fingerprint fail before fetching the CA, with the
    # command to obtain the fingerprint on the hub machine.
    foreach ($trustCase in @(
        @{ Name = "PowerShell 5.1"; Error = $winPsTrust },
        @{ Name = "PowerShell 7"; Error = $ps7Trust }
    )) {
        $result = Invoke-HubTrustScenario -HealthException $trustCase.Error
        Assert ($result.CaFetchCalls -eq 0) "$($trustCase.Name) trust failure without CaSha256 must fail before fetching the CA"
        Assert ([bool]$result.Failure) "$($trustCase.Name) trust failure without CaSha256 must fail the installer"
        Assert ($result.Failure -like "*CaSha256*") "$($trustCase.Name) failure must name CaSha256 (got: $($result.Failure))"
        Assert ($result.Failure -like "*sed '/-----/d'*") "$($trustCase.Name) failure must show how to compute the fingerprint (got: $($result.Failure))"
        Assert ($result.Failure -like "*base64 -d*") "$($trustCase.Name) failure must show the base64 decode step (got: $($result.Failure))"
        Assert ($result.Failure -like "*sha256sum*") "$($trustCase.Name) failure must show sha256sum (got: $($result.Failure))"
        Assert ($result.Failure -like "*InsecureTrustOnFirstUse*") "$($trustCase.Name) failure must mention the explicit opt-in (got: $($result.Failure))"
        Assert (-not $result.CaFileExists) "$($trustCase.Name) missing fingerprint must not write the CA file"
    }

    # Existing hub-ca.crt is not trusted on faith: a missing or wrong pin
    # leaves it intact and installs nothing.
    $result = Invoke-HubTrustScenario -HealthException $winPsTrust -ExistingCa "OLD-CA"
    Assert ([bool]$result.Failure) "reinstall without CaSha256 must fail"
    Assert ($result.CaFileContent -eq "OLD-CA") "reinstall without CaSha256 must leave the old CA file intact"

    $wrongPin = ("0" * 64)
    $result = Invoke-HubTrustScenario -HealthException $winPsTrust -CaSha256Value $wrongPin -ExistingCa "OLD-CA"
    Assert ($result.CaFetchCalls -eq 1) "trust failure with a pin must fetch the CA to check it"
    Assert ([bool]$result.Failure) "a wrong CaSha256 must fail"
    Assert ($result.Failure -like "*fingerprint does not match*") "wrong CaSha256 should report a fingerprint mismatch (got: $($result.Failure))"
    Assert ($result.PostHealthCalls -eq 0) "wrong CaSha256 must not make the following HTTPS call"
    Assert ($result.CaFileContent -eq "OLD-CA") "wrong CaSha256 must leave the old CA file intact"

    # Matching fingerprint succeeds, keeps the CA in the state dir only, and
    # applies the ACL to the temp file before the atomic move.
    $result = Invoke-HubTrustScenario -HealthException $ps7Trust -CaSha256Value $global:TestCaSha256.ToUpperInvariant() -ExistingCa "OLD-CA"
    Assert (-not $result.Failure) "a matching CaSha256 must succeed (got: $($result.Failure))"
    Assert ($result.CaFetchCalls -eq 1) "a pin should fetch the CA once"
    Assert ($result.PostHealthCalls -eq 1) "the following HTTPS call must validate against the fetched CA"
    Assert ($null -ne $result.Returned) "Ensure-HubTrust should return the validated CA certificate for later downloads"
    Assert ($result.Returned -is [System.Security.Cryptography.X509Certificates.X509Certificate2]) "Ensure-HubTrust must return only the certificate"
    Assert ($result.CaFileExists) "a matching pin should install hub-ca.crt"
    Assert ((Get-PemDerSha256 $result.CaFileContent) -eq $global:TestCaSha256) "hub-ca.crt must contain the verified CA DER"
    Assert ($result.CaFileContent -cne $global:TestCaPem) "hub-ca.crt must be rewritten from the verified DER, not copied"
    $pemBodyLines = @($result.CaFileContent -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^-----' })
    Assert (@($pemBodyLines | Where-Object { $_.Length -gt 64 }).Count -eq 0) "hub-ca.crt base64 lines must be 64 characters or less"
    Assert ($result.ProtectedPaths.Count -ge 1) "the CA file must be ACL-locked"
    Assert ($result.ProtectedPaths[0] -like "*.part") "the ACL must be applied to the temporary file before it is moved into place"
    Assert (($result.LogMessages -join "`n") -like "*fingerprint matches*") "success should log the fingerprint check"

    $thumbprint = $global:TestCaCert.Thumbprint
    $found = @(Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $thumbprint })
    Assert ($found.Count -eq 0) "the hub CA must NOT be installed into the Windows LocalMachine Root store"

    $installerText = Get-Content -LiteralPath $installerPath -Raw
    Assert ($installerText -notmatch 'X509Store') "install.ps1 must not touch the Windows certificate store"
    Assert ($installerText -match 'CustomRootTrust') "install.ps1 must validate with X509Chain CustomRootTrust"
    Assert ($installerText -match 'RemoteCertificateChainErrors') "install.ps1 must reject policy errors other than RemoteCertificateChainErrors"
    Assert ($installerText -notmatch 'ServerCertificateValidationCallback\s*=\s*\{\s*\$true') "install.ps1 must never use an always-true callback"
    Assert ($installerText -notmatch 'ServerCertificateCustomValidationCallback\s*=\s*\$') "install.ps1 must not use a PowerShell ScriptBlock as the TLS validator"
    Assert ($installerText -match 'pwsh') "install.ps1 must tell PowerShell 5.1 users to re-run with pwsh for a private CA"

    # Explicit opt-in allows an unpinned CA, with a warning.
    $result = Invoke-HubTrustScenario -HealthException $winPsTrust -Insecure $true
    Assert (-not $result.Failure) "InsecureTrustOnFirstUse must allow an unpinned CA (got: $($result.Failure))"
    Assert ($result.CaFetchCalls -eq 1) "InsecureTrustOnFirstUse should fetch the CA"
    Assert ($result.PostHealthCalls -eq 1) "InsecureTrustOnFirstUse should validate the following HTTPS call against that CA"
    Assert ($result.CaFileExists) "InsecureTrustOnFirstUse should install hub-ca.crt"
    Assert (($result.LogMessages -join "`n") -like "*WARNING*") "InsecureTrustOnFirstUse must print a warning"
    Assert (($result.LogMessages -join "`n") -like "*InsecureTrustOnFirstUse*") "the warning must name the opt-in"

    # The following HTTPS call failing (e.g. hostname mismatch) leaves the old
    # CA file intact and does not proceed.
    $result = Invoke-HubTrustScenario -HealthException $winPsTrust -CaSha256Value $global:TestCaSha256 -PostHealthError "RemoteCertificateNameMismatch" -ExistingCa "OLD-CA"
    Assert ([bool]$result.Failure) "a bad certificate for the following call must fail"
    Assert ($result.Failure -like "*still not trusted*") "a post-fetch trust failure should say the hub is still not trusted (got: $($result.Failure))"
    Assert ($result.PostHealthCalls -eq 1) "the following HTTPS call should have been attempted"
    Assert ($result.CaFileContent -eq "OLD-CA") "a failed following call must leave the old CA file intact"

    # A successful health check does nothing.
    $result = Invoke-HubTrustScenario -Success
    Assert ($result.CaFetchCalls -eq 0) "a successful health check must not fetch the CA"
    Assert ($result.PostHealthCalls -eq 0) "a successful health check must not make a second call"
    Assert (-not $result.Failure) "a successful health check must not fail ($($result.Failure))"

    # Certificate validation helper: chain must be rooted in THIS CA only, and
    # a hostname mismatch must be refused.
    $chainErrors = [System.Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors
    $nameMismatch = [System.Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch
    $validateLeaf = New-TestServerCertificate -CaCert $global:TestCaCert -DnsNames @("localhost")
    Assert (Test-HubServerCertificate -Certificate $validateLeaf -SslPolicyErrors $chainErrors -CaCertificate $global:TestCaCert) "a certificate should validate against this CA with only the expected chain error"
    Assert (-not (Test-HubServerCertificate -Certificate $validateLeaf -SslPolicyErrors $nameMismatch -CaCertificate $global:TestCaCert)) "a hostname mismatch must be refused"
    Assert (-not (Test-HubServerCertificate -Certificate $validateLeaf -SslPolicyErrors ($chainErrors -bor $nameMismatch) -CaCertificate $global:TestCaCert)) "a chain error plus hostname mismatch must be refused"
    $otherCa = New-TestCaCertificate "CN=Other CA"
    Assert (-not (Test-HubServerCertificate -Certificate $validateLeaf -SslPolicyErrors $chainErrors -CaCertificate $otherCa)) "a certificate must not validate against a different CA"

    # The compiled validator must return a real boolean.
    $validateResult = [Huginn.HubTls]::Validate($validateLeaf, $null, $chainErrors, $global:TestCaCert)
    Assert ($validateResult -is [bool]) "Validate must return a real boolean"
    Assert $validateResult "a server certificate signed by this CA must validate"

    # Real HTTPS round trip through a local TLS server.
    $serverBodyText = "exact-response-body"
    $serverBodyBytes = [System.Text.Encoding]::UTF8.GetBytes($serverBodyText)
    $goodServerCert = New-TestServerCertificate -CaCert $global:TestCaCert -DnsNames @("localhost")
    $server = [HuginnTest.LocalTlsServer]::new($goodServerCert)
    try {
        $server.Body = $serverBodyBytes
        $tlsUrl = "https://localhost:$($server.Port)/healthz"
        $response = Invoke-HubWebRequestReal -Uri $tlsUrl -TimeoutSec 10 -CaCertificate $global:TestCaCert
        Assert ($response.Content -is [string]) "Invoke-HubWebRequest Content must be a string"
        Assert ($response.Content -ceq $serverBodyText) "Invoke-HubWebRequest Content must be exact (got: $($response.Content))"
        Assert ($response.StatusCode -eq 200) "Invoke-HubWebRequest StatusCode must be 200"
        $downloadPath = Join-Path $testRoot "download.bin"
        $null = Invoke-HubWebRequestReal -Uri $tlsUrl -OutFile $downloadPath -TimeoutSec 10 -CaCertificate $global:TestCaCert
        $downloaded = [System.IO.File]::ReadAllBytes($downloadPath)
        Assert ([Convert]::ToBase64String($downloaded) -eq [Convert]::ToBase64String($serverBodyBytes)) "downloaded file must be identical to the response"
    }
    finally {
        $server.Dispose()
    }

    # Certificates that must not be accepted by the custom CA validator.
    $wrongNameCert = New-TestServerCertificate -CaCert $global:TestCaCert -DnsNames @("other.example")
    Assert-TlsRequestRefused -ServerCert $wrongNameCert -Ca $global:TestCaCert -Message "a certificate for another hostname must be refused"
    $otherServerCert = New-TestServerCertificate -CaCert $otherCa -DnsNames @("localhost")
    Assert-TlsRequestRefused -ServerCert $otherServerCert -Ca $global:TestCaCert -Message "a certificate signed by another CA must be refused"
    $selfSignedCert = New-TestServerCertificate -DnsNames @("localhost")
    Assert-TlsRequestRefused -ServerCert $selfSignedCert -Ca $global:TestCaCert -Message "a self-signed certificate must be refused"

    # Set-WorkerHubCa runs `set-hub-ca <ca file> --state-dir <dir>` on the
    # worker binary and fails with the exit code when the worker refuses.
    function New-FakeWorkerCommand([string]$Path, [int]$ExitCode, [string]$LogFile) {
        $content = "@echo off`r`n:loop`r`nif `"%~1`"==`"`" goto done`r`n>>`"$LogFile`" echo %~1`r`nshift`r`ngoto loop`r`n:done`r`nexit /b $ExitCode`r`n"
        [System.IO.File]::WriteAllText($Path, $content, [System.Text.ASCIIEncoding]::new())
    }

    $hubCaTestDir = Join-Path $testRoot "set-worker-hub-ca"
    New-Item -ItemType Directory -Path $hubCaTestDir -Force | Out-Null
    $caPath = Join-Path $hubCaTestDir "hub-ca.crt"
    $stateDir = Join-Path $hubCaTestDir "state"
    $argsLog = Join-Path $hubCaTestDir "args.txt"
    $okBinary = Join-Path $hubCaTestDir "worker-ok.cmd"
    New-FakeWorkerCommand -Path $okBinary -ExitCode 0 -LogFile $argsLog
    $null = Set-WorkerHubCa -Binary $okBinary -StateDir $stateDir -CaFile $caPath
    Assert (Test-Path -LiteralPath $argsLog) "Set-WorkerHubCa must call the worker binary"
    $loggedArgs = @(Get-Content -LiteralPath $argsLog)
    Assert ($loggedArgs.Count -eq 4) "Set-WorkerHubCa must pass exactly 4 arguments (got: $($loggedArgs -join ' | '))"
    Assert ($loggedArgs[0] -eq "set-hub-ca") "the first argument must be set-hub-ca (got: $($loggedArgs[0]))"
    Assert ($loggedArgs[1] -eq $caPath) "the second argument must be the CA file (got: $($loggedArgs[1]))"
    Assert ($loggedArgs[2] -eq "--state-dir") "the third argument must be --state-dir (got: $($loggedArgs[2]))"
    Assert ($loggedArgs[3] -eq $stateDir) "the fourth argument must be the state dir (got: $($loggedArgs[3]))"

    $badLog = Join-Path $hubCaTestDir "bad-args.txt"
    $badBinary = Join-Path $hubCaTestDir "worker-fail.cmd"
    New-FakeWorkerCommand -Path $badBinary -ExitCode 7 -LogFile $badLog
    $failure = $null
    try {
        $null = Set-WorkerHubCa -Binary $badBinary -StateDir $stateDir -CaFile $caPath
    }
    catch {
        $failure = $_.Exception.Message
    }
    Assert ([bool]$failure) "Set-WorkerHubCa must fail when the worker exits non-zero"
    Assert ($failure -like "*exit code 7*") "Set-WorkerHubCa must report the worker exit code (got: $failure)"
    # The exit code 7 above is expected: do not leave it as the result of this script.
    $global:LASTEXITCODE = 0

    # The existing-identity branch must record the CA only after a CA was
    # validated in this run (otherwise a public hub or an OS-trusted CA would
    # overwrite a working state for no reason).
    $existingBranch = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.IfStatementAst] -and
        $node.Clauses.Count -eq 1 -and
        $node.Clauses[0].Item1.Extent.Text.Trim() -eq '$existing'
    }, $true)
    Assert ($null -ne $existingBranch) "install.ps1 must have an if (`$existing) branch"
    $guardedCall = $existingBranch.Clauses[0].Item2.Find({
        param($node)
        if ($node -isnot [System.Management.Automation.Language.IfStatementAst]) { return $false }
        $condition = ($node.Clauses | ForEach-Object { $_.Item1.Extent.Text }) -join ' '
        if ($condition -notmatch '\$HubCaValidationCert') { return $false }
        return $null -ne $node.Clauses[0].Item2.Find({
            param($inner)
            $inner -is [System.Management.Automation.Language.CommandAst] -and
            $inner.GetCommandName() -eq "Set-WorkerHubCa"
        }, $true)
    }, $true)
    Assert ($null -ne $guardedCall) "the `$existing branch must call Set-WorkerHubCa only when `$HubCaValidationCert is set"

    Write-Host "PASS: hub CA trust tests"
}
finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
