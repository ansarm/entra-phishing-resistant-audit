# Read-only audit of phishing-resistant credentials for enabled member users.
# Install once: Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users -Scope CurrentUser
param([int]$MaxUsers = 0)   # 0 = everyone
$ErrorActionPreference = 'Stop'

# Interactive sign-in (WAM on Windows)
Connect-MgGraph -Scopes 'User.Read.All', 'UserAuthenticationMethod.Read.All' -ContextScope Process -NoWelcome

$users = @(Get-MgUser -All -Filter 'accountEnabled eq true' -Property Id, DisplayName, UserPrincipalName, AccountEnabled, UserType |
    Where-Object { $_.UserType -eq 'Member' })
if ($MaxUsers) { $users = @($users | Select-Object -First $MaxUsers) }

$ours = 'fido2', 'windowsHelloForBusiness', 'platformCredential'
$notQualifying = 'password', 'phone', 'email', 'microsoftAuthenticator', 'passwordlessMicrosoftAuthenticator',
    'softwareOath', 'hardwareOath', 'temporaryAccessPass', 'qrCodePin', 'external'

function Flag($value) { if ($err) { 'UNKNOWN' } else { [bool]$value } }

$i = 0
$report = foreach ($u in $users) {
    $i++
    Write-Progress -Activity 'Auditing' -Status "$i of $($users.Count)" -PercentComplete (100 * $i / $users.Count)

    $err = $null
    try {
        $uri = "/v1.0/users/$($u.Id)/authentication/methods"
        $methods = @(do {
            $page = Invoke-MgGraphRequest -Method GET -Uri $uri
            $page.value
            $uri = $page.'@odata.nextLink'
        } while ($uri))
    }
    catch { $methods = @(); $err = $_.Exception.Message }

    $types = @($methods | ForEach-Object { $_.'@odata.type' -replace '#microsoft\.graph\.|AuthenticationMethod$' })
    $fido  = @($methods | Where-Object { $_.'@odata.type' -match 'fido2' })
    $hello = @($methods | Where-Object { $_.'@odata.type' -match 'windowsHello' })
    $psso  = @($methods | Where-Object { $_.'@odata.type' -match 'platformCredential' })
    $other = @($types | Where-Object { $_ -notin $ours })

    $weakHello = @($hello | Where-Object { $_.keyStrength -ne 'normal' })
    $unknown   = @($other | Where-Object { $_ -notin $notQualifying })
    $synced    = @($fido | Where-Object { $_.passkeyType -eq 'synced' })

    $verified = $fido.Count -gt 0 -or $hello.Count -gt $weakHello.Count
    $review   = $psso.Count -gt 0 -or $weakHello.Count -gt 0 -or $unknown.Count -gt 0

    $status = if ($err) { 'QUERY FAILED' }
        elseif ($verified) { 'COMPLIANT' }
        elseif ($review)   { 'REVIEW REQUIRED' }
        else               { 'NON-COMPLIANT' }

    $notes = @(
        if ($err) { $err }
        if ($psso) { 'Platform credential: Graph cannot confirm Secure Enclave (' + (($psso | ForEach-Object { $_.displayName }) -join ', ') + ')' }
        if ($weakHello) { 'Windows Hello key strength is not normal' }
        if ($synced) { 'Has a synced passkey (not device-bound)' }
        if ($unknown) { "Unrecognised method: $($unknown -join ', ')" }
    )

    [pscustomobject]@{
        DisplayName                        = $u.DisplayName
        UserPrincipalName                  = $u.UserPrincipalName
        ObjectId                           = $u.Id
        AccountEnabled                     = $u.AccountEnabled
        FIDO2Registered                    = Flag $fido.Count
        PasskeyRegistered                  = Flag @($fido | Where-Object { $_.passkeyType -in 'deviceBound', 'synced' }).Count
        WindowsHelloRegistered             = Flag $hello.Count
        ApplePSSORegistered                = Flag @($psso | Where-Object { $_.platform -eq 'macOS' }).Count
        ApplePSSOKeyStrength               = ($psso | ForEach-Object { $_.keyStrength }) -join ';'
        ApplePSSOPlatform                  = ($psso | ForEach-Object { $_.platform }) -join ';'
        OtherAuthenticationMethods         = $other -join ';'
        TotalAuthenticationMethods         = if ($err) { '' } else { $methods.Count }
        PhishingResistantCredentialPresent = switch ($status) { 'COMPLIANT' { 'TRUE' } 'NON-COMPLIANT' { 'FALSE' } default { 'UNKNOWN' } }
        ComplianceStatus                   = $status
        QueryStatus                        = if ($err) { 'FAILED' } else { 'SUCCESS' }
        AssessmentNotes                    = $notes -join ' | '
    }
}

$out = (New-Item -ItemType Directory -Path "AuthAudit_$(Get-Date -Format yyyyMMdd_HHmmss)").FullName
$report | Export-Csv "$out\AllUsers.csv" -NoTypeInformation -Encoding UTF8
$report | Where-Object { $_.ComplianceStatus -eq 'NON-COMPLIANT' } |
    Export-Csv "$out\NonCompliant.csv" -NoTypeInformation -Encoding UTF8
$report | Where-Object { $_.ComplianceStatus -in 'REVIEW REQUIRED', 'QUERY FAILED' } |
    Export-Csv "$out\Investigate.csv" -NoTypeInformation -Encoding UTF8

$count = @{}
$report | Group-Object ComplianceStatus | ForEach-Object { $count[$_.Name] = $_.Count }
$total = @($report).Count
[pscustomobject]@{
    'Enabled member users' = $total
    'Successfully assessed' = $total - [int]$count['QUERY FAILED']
    'Compliant'            = [int]$count['COMPLIANT']
    'Non-compliant'        = [int]$count['NON-COMPLIANT']
    'Review required'      = [int]$count['REVIEW REQUIRED']
    'Query failed'         = [int]$count['QUERY FAILED']
    'Compliance %'         = if ($total) { [math]::Round(100 * [int]$count['COMPLIANT'] / $total, 2) } else { 0 }
} | Format-List

Write-Host "Reports saved to $out"
Disconnect-MgGraph | Out-Null
