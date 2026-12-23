param(
    [Parameter(Mandatory=$true)][string]$Binary,
    [Parameter(Mandatory=$true)][string]$Output
)
$ErrorActionPreference = 'Stop'
$labBinaryPath = (Resolve-Path -LiteralPath $Binary).Path
$labOutputPath = [IO.Path]::GetFullPath($Output)
if ($labOutputPath -eq $labBinaryPath -or [IO.Path]::GetExtension($labOutputPath) -ne '.json') { throw 'Signature output must be a separate JSON file.' }
$labSignature = Get-AuthenticodeSignature -LiteralPath $labBinaryPath
$labSigner = if ($null -ne $labSignature.SignerCertificate) {
    $labSignature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
} else { $null }
$labRecord = [ordered]@{
    observed_at_utc=[DateTime]::UtcNow.ToString('o')
    method='Windows Get-AuthenticodeSignature'
    file_sha256=(Get-FileHash -LiteralPath $labBinaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
    file_bytes=(Get-Item -LiteralPath $labBinaryPath).Length
    status=[string]$labSignature.Status
    signature_type=[string]$labSignature.SignatureType
    signer_common_name=$labSigner
    timestamp_present=($null -ne $labSignature.TimeStamperCertificate)
}
$labRecord | ConvertTo-Json | Set-Content -LiteralPath $labOutputPath -Encoding utf8
Write-Output ('Saved allowlisted signature observation; status=' + [string]$labSignature.Status)
