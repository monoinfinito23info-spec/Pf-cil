[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^PF-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}$')]
    [string]$deviceId
)

$secureSecret = $null
$secretPtr = [IntPtr]::Zero
$secret = $null
$hmac = $null

try {
    $secureSecret = Read-Host -Prompt 'Introduza o LIC_SECRET usado no app' -AsSecureString
    if ($secureSecret.Length -eq 0) {
        throw 'LIC_SECRET não pode estar vazio.'
    }

    $secretPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureSecret)
    $secret = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($secretPtr)
    $normalizedId = ($deviceId -replace '[^A-Za-z0-9]', '').ToUpperInvariant()
    $keyBytes = [Text.Encoding]::UTF8.GetBytes($secret)
    $messageBytes = [Text.Encoding]::UTF8.GetBytes("PFACIL:$normalizedId")

    $hmac = [Security.Cryptography.HMACSHA256]::new($keyBytes)
    $digest = $hmac.ComputeHash($messageBytes)
    $hex = [BitConverter]::ToString($digest).Replace('-', '').ToUpperInvariant().Substring(0, 16)
    $activationKey = $hex -replace '(.{4})(?=.)', '$1-'

    Write-Output $activationKey
}
finally {
    if ($hmac) {
        $hmac.Dispose()
    }
    if ($secretPtr -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($secretPtr)
    }
    if ($secureSecret) {
        $secureSecret.Dispose()
    }
    Remove-Variable secret, keyBytes, messageBytes, digest, hex, activationKey -ErrorAction SilentlyContinue
}
