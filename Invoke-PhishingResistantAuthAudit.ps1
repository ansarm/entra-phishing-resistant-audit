#Requires -Version 7.2
#Requires -Modules @{ ModuleName = 'Microsoft.Graph.Authentication'; ModuleVersion = '2.0.0' }
#Requires -Modules @{ ModuleName = 'Microsoft.Graph.Users'; ModuleVersion = '2.0.0' }

<#
.SYNOPSIS
    Read-only audit of enabled member users for registered phishing-resistant credentials.

.DESCRIPTION
    Reads each user's methods from GET /v1.0/users/{id}/authentication/methods (sent in JSON
    batches) and classifies each user as COMPLIANT, NON-COMPLIANT, REVIEW REQUIRED or
    QUERY FAILED.

    The only POST this script issues is to /v1.0/$batch, and every request inside a batch is a GET.
    It does not create, change or delete anything in the tenant.

    This measures REGISTRATION. It does not show that a credential is still usable, that the user
    signs in with it, or that Conditional Access requires it.

.PARAMETER SecureEnclaveVerifiedDevicesPath
    Optional CSV with a 'DeviceId' column listing Macs that you have independently confirmed (for
    example from MDM) are registered with the Platform SSO UserSecureEnclaveKey method.
    Graph cannot establish this itself. Without the list, Mac platform credentials are
    REVIEW REQUIRED.

.PARAMETER RequestDeviceReadScope
    Delegated mode only. Also requests Device.Read.All. Use it only if the ApplePSSODeviceId column
    comes back empty without it.

.PARAMETER MaxUsers
    Pilot mode: assess only the first N users. 0 means all users.

.EXAMPLE
    ./Invoke-PhishingResistantAuthAudit.ps1 -TenantId <tenant> -ClientId <app> -MaxUsers 25

.EXAMPLE
    ./Invoke-PhishingResistantAuthAudit.ps1 -TenantId <tenant> -ClientId <app> `
        -AuthMode Certificate -CertificateThumbprint <thumbprint> -OutputDirectory C:\Audit
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$TenantId,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$ClientId,
    [ValidateSet('Delegated', 'Certificate')][string]$AuthMode = 'Delegated',
    [string]$CertificateThumbprint,
    [switch]$UseDeviceCode,
    [ValidateSet('Global', 'USGov', 'USGovDoD', 'China')][string]$Environment = 'Global',
    [string]$OutputDirectory = (Join-Path (Get-Location) ('PhishResistantAudit_{0:yyyyMMdd_HHmmss}' -f (Get-Date))),
    [string]$SecureEnclaveVerifiedDevicesPath,
    [switch]$RequestDeviceReadScope,
    [ValidateRange(1, 20)][int]$BatchSize = 20,
    [ValidateRange(0, 10000)][int]$MinBatchDelayMs = 250,
    [ValidateRange(1, 10)][int]$MaxRetries = 6,
    [ValidateRange(0, 2147483647)][int]$MaxUsers = 0
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

#region ---- Constants ----------------------------------------------------------------------------

$TransientStatus = @(0, 408, 429, 500, 502, 503, 504)

# Method types that never qualify on their own. Anything not listed here and not handled
# explicitly in Get-UserAssessment is treated as unrecognised and sent to review.
$NonQualifyingTypes = @(
    'passwordAuthenticationMethod'
    'phoneAuthenticationMethod'
    'emailAuthenticationMethod'
    'microsoftAuthenticatorAuthenticationMethod'
    'passwordlessMicrosoftAuthenticatorAuthenticationMethod'
    'softwareOathAuthenticationMethod'
    'hardwareOathAuthenticationMethod'
    'temporaryAccessPassAuthenticationMethod'
    'qrCodePinAuthenticationMethod'
    'externalAuthenticationMethod'
)

# AAGUID that Microsoft documents for Platform Credential for macOS used as a passkey.
$MacPlatformCredentialAaGuid = '7fd635b3-2ef9-4542-8d9d-164f2c771efc'

$UserColumns = @(
    'DisplayName', 'UserPrincipalName', 'ObjectId',
    'FIDO2Registered', 'PasskeyRegistered', 'WindowsHelloRegistered',
    'ApplePSSORegistered', 'ApplePSSOKeyStrength', 'ApplePSSOPlatform',
    'OtherAuthenticationMethods', 'TotalAuthenticationMethods',
    'PhishingResistantCredentialPresent', 'ComplianceStatus', 'QueryStatus', 'AssessmentNotes',
    # Additional columns
    'AccountEnabled', 'PasskeyTypes', 'Fido2Models', 'Fido2AttestationLevels',
    'WindowsHelloKeyStrength', 'ApplePSSODisplayName', 'ApplePSSOCreatedDateTime',
    'ApplePSSODeviceName', 'ApplePSSODeviceId', 'ApplePSSOSecureEnclave'
)

$MethodColumns = @(
    'UserPrincipalName', 'ObjectId', 'MethodType', 'MethodId', 'DisplayName', 'CreatedDateTime',
    'LastUsedDateTime', 'Platform', 'KeyStrength', 'PasskeyType', 'AttestationLevel', 'Model',
    'AaGuid', 'Assessment'
)

#endregion

#region ---- Logging and CSV ----------------------------------------------------------------------

function Write-AuditLog {
    param([Parameter(Mandatory)][string]$Message, [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO')
    # Defensive redaction. The script never handles secrets directly.
    $safe = $Message -replace '(?i)bearer\s+[A-Za-z0-9\-\._~\+\/=]+', 'Bearer [REDACTED]'
    $safe = $safe -replace 'eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+', '[REDACTED-TOKEN]'
    $line = '{0:yyyy-MM-ddTHH:mm:ssZ} [{1}] {2}' -f (Get-Date).ToUniversalTime(), $Level, $safe
    Add-Content -LiteralPath $script:LogPath -Value $line -Encoding utf8
    switch ($Level) {
        'WARN'  { Write-Warning $safe }
        'ERROR' { Write-Host $line -ForegroundColor Red }
        default { Write-Verbose $line }
    }
}

function ConvertTo-SafeCsvValue {
    # Stops directory-controlled strings being run as formulas when a CSV is opened in Excel.
    param($Value)
    if ($Value -is [string] -and $Value -match '^[=+\-@\t\r]') { return "'$Value" }
    return $Value
}

function New-CsvFile {
    param([string]$Path, [string[]]$Columns)
    $header = ($Columns | ForEach-Object { '"{0}"' -f $_ }) -join ','
    Set-Content -LiteralPath $Path -Value $header -Encoding utf8BOM
}

function Add-CsvRows {
    param([string]$Path, [object[]]$Rows)
    if ($null -eq $Rows -or $Rows.Count -eq 0) { return }
    $clean = foreach ($row in $Rows) {
        $copy = [ordered]@{}
        foreach ($p in $row.PSObject.Properties) { $copy[$p.Name] = ConvertTo-SafeCsvValue $p.Value }
        [pscustomobject]$copy
    }
    $clean | Export-Csv -LiteralPath $Path -Append -NoTypeInformation -Encoding utf8
}

#endregion

#region ---- Graph helpers ------------------------------------------------------------------------

function Get-Value {
    # Safe lookup in the hashtables returned by Invoke-MgGraphRequest.
    param($Table, [string]$Name)
    if ($Table -is [System.Collections.IDictionary]) {
        foreach ($key in $Table.Keys) { if ($key -ieq $Name) { return $Table[$key] } }
    }
    return $null
}

function Format-GraphDate {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    return "$Value"
}

function Get-CreatedDate {
    # Microsoft's resource pages say createdDateTime; some response examples show creationDateTime.
    param($Method)
    $value = Get-Value $Method 'createdDateTime'
    if ($null -eq $value) { $value = Get-Value $Method 'creationDateTime' }
    return Format-GraphDate $value
}

function Get-HttpStatusFromError {
    param($ErrorRecord)
    $ex = $ErrorRecord.Exception
    if ($ex.PSObject.Properties['Response'] -and $ex.Response) { return [int]$ex.Response.StatusCode }
    if ($ex.PSObject.Properties['StatusCode'] -and $ex.StatusCode) { return [int]$ex.StatusCode }
    return 0
}

function Get-RetryDelaySeconds {
    param($RetryAfter, [int]$Attempt)
    $seconds = 0
    if ($null -ne $RetryAfter -and [int]::TryParse("$RetryAfter", [ref]$seconds) -and $seconds -gt 0) {
        return $seconds
    }
    return [int][math]::Min(120, [math]::Pow(2, $Attempt + 1)) + (Get-Random -Minimum 0 -Maximum 3)
}

function Invoke-GraphWithRetry {
    param([ValidateSet('GET', 'POST')][string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, $Body)

    if ($Method -eq 'POST' -and $Uri -ne '/v1.0/$batch') {
        throw "Read-only guard: POST is permitted only to /v1.0/`$batch (attempted $Uri)."
    }

    for ($attempt = 0; $attempt -le $MaxRetries; $attempt++) {
        try {
            $request = @{ Method = $Method; Uri = $Uri; OutputType = 'HashTable' }
            if ($null -ne $Body) {
                $request.Body = $Body | ConvertTo-Json -Depth 8 -Compress
                $request.ContentType = 'application/json'
            }
            return Invoke-MgGraphRequest @request
        }
        catch {
            $status = Get-HttpStatusFromError $_
            if ($status -notin $TransientStatus -or $attempt -eq $MaxRetries) { throw }

            $retryAfter = $null
            $ex = $_.Exception
            if ($ex.PSObject.Properties['Response'] -and $ex.Response -and $ex.Response.Headers.RetryAfter -and
                $ex.Response.Headers.RetryAfter.Delta) {
                $retryAfter = [int]$ex.Response.Headers.RetryAfter.Delta.TotalSeconds
            }
            $delay = Get-RetryDelaySeconds -RetryAfter $retryAfter -Attempt $attempt
            Write-AuditLog "Transient error (HTTP $status) on $Method $Uri. Waiting $delay s (retry $($attempt + 1)/$MaxRetries)." WARN
            Start-Sleep -Seconds $delay
        }
    }
}

function New-QueryResult {
    param([string]$Status, [object[]]$Methods = @(), [string]$ErrorText = '', [int]$HttpStatus = 0)
    return @{ Status = $Status; Methods = $Methods; Error = $ErrorText; HttpStatus = $HttpStatus }
}

function Get-AuthMethodsBatch {
    # Returns a hashtable: userId -> query result. Every input user gets exactly one result.
    param([Parameter(Mandatory)][object[]]$Users)

    $results = @{}
    $pending = [ordered]@{}
    for ($i = 0; $i -lt $Users.Count; $i++) { $pending["r$i"] = $Users[$i] }

    for ($attempt = 0; $attempt -le $MaxRetries -and $pending.Count -gt 0; $attempt++) {
        $requests = @(foreach ($key in @($pending.Keys)) {
            @{ id = $key; method = 'GET'; url = "/users/$($pending[$key].Id)/authentication/methods" }
        })

        try {
            $response = Invoke-GraphWithRetry -Method POST -Uri '/v1.0/$batch' -Body @{ requests = $requests }
        }
        catch {
            $status = Get-HttpStatusFromError $_
            Write-AuditLog "Batch request failed (HTTP $status): $($_.Exception.Message)" ERROR
            foreach ($key in @($pending.Keys)) {
                $results[$pending[$key].Id] = New-QueryResult -Status 'FAILED' -HttpStatus $status -ErrorText "Batch request failed (HTTP $status)"
                $pending.Remove($key)
            }
            break
        }

        $wait = 0
        $throttled = $false
        foreach ($item in @(Get-Value $response 'responses')) {
            $key = [string](Get-Value $item 'id')
            if (-not $pending.Contains($key)) { continue }
            $user = $pending[$key]
            $status = [int](Get-Value $item 'status')
            $body = Get-Value $item 'body'

            if ($status -eq 200 -and $body -is [System.Collections.IDictionary] -and $body.Keys -contains 'value') {
                $methods = [System.Collections.Generic.List[object]]::new()
                foreach ($m in @(Get-Value $body 'value')) { if ($null -ne $m) { $methods.Add($m) } }
                $queryStatus = 'SUCCESS'
                $errorText = ''
                $next = Get-Value $body '@odata.nextLink'
                while ($next) {
                    try {
                        $page = Invoke-GraphWithRetry -Uri $next
                        foreach ($m in @(Get-Value $page 'value')) { if ($null -ne $m) { $methods.Add($m) } }
                        $next = Get-Value $page '@odata.nextLink'
                    }
                    catch {
                        $queryStatus = 'PARTIAL'
                        $errorText = "A later results page failed (HTTP $(Get-HttpStatusFromError $_))"
                        Write-AuditLog "User $($user.Id): $errorText" ERROR
                        $next = $null
                    }
                }
                $results[$user.Id] = New-QueryResult -Status $queryStatus -Methods $methods.ToArray() -ErrorText $errorText -HttpStatus 200
                $pending.Remove($key)
            }
            elseif ($status -in $TransientStatus -and $attempt -lt $MaxRetries) {
                if ($status -eq 429) { $throttled = $true }
                $retryAfter = Get-Value (Get-Value $item 'headers') 'Retry-After'
                $wait = [math]::Max($wait, (Get-RetryDelaySeconds -RetryAfter $retryAfter -Attempt $attempt))
            }
            else {
                $graphError = Get-Value $body 'error'
                $errorText = "HTTP $status $(Get-Value $graphError 'code'): $(Get-Value $graphError 'message')"
                $results[$user.Id] = New-QueryResult -Status 'FAILED' -HttpStatus $status -ErrorText $errorText
                Write-AuditLog "User $($user.Id): $errorText" ERROR
                $pending.Remove($key)
            }
        }

        if ($throttled) {
            # Slow the whole run down, not just this retry.
            $script:BatchDelayMs = [math]::Min(10000, [math]::Max(1000, $script:BatchDelayMs * 2))
            Write-AuditLog "Throttled (429). Delay between batches is now $($script:BatchDelayMs) ms." WARN
        }
        if ($pending.Count -gt 0 -and $attempt -lt $MaxRetries) {
            if ($wait -le 0) { $wait = Get-RetryDelaySeconds -RetryAfter $null -Attempt $attempt }
            Start-Sleep -Seconds $wait
        }
    }

    foreach ($key in @($pending.Keys)) {
        $user = $pending[$key]
        $results[$user.Id] = New-QueryResult -Status 'FAILED' -ErrorText "No successful response after $MaxRetries retries"
        Write-AuditLog "User $($user.Id): retries exhausted." ERROR
    }
    return $results
}

function Get-PlatformCredentialDevice {
    # The device relationship is returned only on a single GET with $expand=device.
    param([string]$UserId, [string]$MethodId)
    $uri = "/v1.0/users/$UserId/authentication/platformCredentialMethods/$([uri]::EscapeDataString($MethodId))" + '?$expand=device'
    try {
        $result = Invoke-GraphWithRetry -Uri $uri
        return @{ Device = (Get-Value $result 'device'); Error = '' }
    }
    catch {
        $status = Get-HttpStatusFromError $_
        Write-AuditLog "User ${UserId}: platform credential device lookup failed (HTTP $status)." WARN
        return @{ Device = $null; Error = "Device lookup failed (HTTP $status)" }
    }
}

#endregion

#region ---- Classification -----------------------------------------------------------------------

function Get-UserAssessment {
    param([Parameter(Mandatory)]$User, [Parameter(Mandatory)][hashtable]$Query)

    $notes        = [System.Collections.Generic.List[string]]::new()
    $methodRows   = [System.Collections.Generic.List[object]]::new()
    $otherTypes   = [System.Collections.Generic.List[string]]::new()
    $passkeyTypes = [System.Collections.Generic.List[string]]::new()
    $models       = [System.Collections.Generic.List[string]]::new()
    $attestations = [System.Collections.Generic.List[string]]::new()
    $helloKs      = [System.Collections.Generic.List[string]]::new()
    $macKs        = [System.Collections.Generic.List[string]]::new()
    $macPlatform  = [System.Collections.Generic.List[string]]::new()
    $macName      = [System.Collections.Generic.List[string]]::new()
    $macCreated   = [System.Collections.Generic.List[string]]::new()
    $macDevName   = [System.Collections.Generic.List[string]]::new()
    $macDevId     = [System.Collections.Generic.List[string]]::new()
    $macEnclave   = [System.Collections.Generic.List[string]]::new()

    $verified = 0; $review = 0; $fido = 0; $hello = 0; $platformMac = 0; $platformOther = 0

    foreach ($method in $Query.Methods) {
        $type = "$(Get-Value $method '@odata.type')" -replace '^#microsoft\.graph\.', ''
        if (-not $type) { $type = 'unknownType' }
        $assessment = 'NOT QUALIFYING'
        $platform = "$(Get-Value $method 'platform')"
        $keyStrength = "$(Get-Value $method 'keyStrength')"
        $passkeyType = "$(Get-Value $method 'passkeyType')"
        $attestation = "$(Get-Value $method 'attestationLevel')"
        $model = "$(Get-Value $method 'model')"
        $aaGuid = "$(Get-Value $method 'aaGuid')"

        switch ($type) {
            'fido2AuthenticationMethod' {
                # FIDO2/WebAuthn is origin-bound, so it qualifies whether device-bound or synced.
                $fido++; $verified++
                $assessment = 'VERIFIED PHISHING-RESISTANT'
                $passkeyTypes.Add($(if ($passkeyType) { $passkeyType } else { 'notReported' }))
                if ($model) { $models.Add($model) }
                $attestations.Add($(if ($attestation) { $attestation } else { 'notReported' }))
                if ($passkeyType -eq 'synced') { $notes.Add('A passkey is synced: phishing-resistant but not device-bound') }
                elseif ($passkeyType -ne 'deviceBound') { $notes.Add('Passkey device binding could not be determined') }
                if ($attestation -ne 'attested') { $notes.Add('A passkey is not attested: authenticator make/model and hardware backing are unverified') }
                if ($aaGuid -eq $MacPlatformCredentialAaGuid) { $notes.Add('A passkey has the Platform Credential for macOS AAGUID') }
            }
            'windowsHelloForBusinessAuthenticationMethod' {
                $hello++
                $helloKs.Add($(if ($keyStrength) { $keyStrength } else { 'notReported' }))
                if ($keyStrength -eq 'normal') {
                    $verified++
                    $assessment = 'VERIFIED PHISHING-RESISTANT'
                }
                else {
                    $review++
                    $assessment = 'REVIEW'
                    $notes.Add("Windows Hello key strength is '$keyStrength': validate the device and key")
                }
            }
            'platformCredentialAuthenticationMethod' {
                if ($platform -eq 'macOS') { $platformMac++ } else { $platformOther++ }
                $macPlatform.Add($(if ($platform) { $platform } else { 'notReported' }))
                $macKs.Add($(if ($keyStrength) { $keyStrength } else { 'notReported' }))
                $macName.Add("$(Get-Value $method 'displayName')")
                $macCreated.Add((Get-CreatedDate $method))

                $lookup = Get-PlatformCredentialDevice -UserId $User.Id -MethodId "$(Get-Value $method 'id')"
                $device = $lookup.Device
                $deviceId = "$(Get-Value $device 'deviceId')"
                $objectId = "$(Get-Value $device 'id')"
                $macDevName.Add("$(Get-Value $device 'displayName')")
                $macDevId.Add($(if ($deviceId) { $deviceId } else { $objectId }))
                if ($lookup.Error) { $notes.Add($lookup.Error) }
                elseif (-not $deviceId) { $notes.Add('Device ID not returned (no device linked, or Device.Read.All may be needed)') }

                $inList = ($deviceId -and $script:VerifiedDevices.Contains($deviceId)) -or
                          ($objectId -and $script:VerifiedDevices.Contains($objectId))

                if ($platform -eq 'macOS' -and $keyStrength -eq 'normal' -and $inList) {
                    $verified++
                    $assessment = 'VERIFIED PHISHING-RESISTANT'
                    $macEnclave.Add('ConfirmedByExternalDeviceList')
                    $notes.Add('Secure Enclave status taken from the supplied device list, not from Graph')
                }
                else {
                    $review++
                    $assessment = 'REVIEW'
                    $macEnclave.Add('NotVerifiable')
                    if ($platform -ne 'macOS') { $notes.Add("Platform credential reports platform '$platform'") }
                    if ($keyStrength -ne 'normal') { $notes.Add("Platform credential key strength is '$keyStrength'") }
                    $notes.Add('Graph does not expose whether this platform credential is Secure Enclave-backed')
                }
            }
            default {
                $otherTypes.Add($type)
                if ($type -notin $NonQualifyingTypes) {
                    $review++
                    $assessment = 'REVIEW'
                    $notes.Add("Unrecognised method type '$type'")
                }
                elseif ($type -eq 'externalAuthenticationMethod') {
                    $notes.Add('External authentication method not counted: Graph does not show its strength')
                }
            }
        }

        $methodRows.Add([pscustomobject][ordered]@{
            UserPrincipalName = $User.UserPrincipalName
            ObjectId          = $User.Id
            MethodType        = $type
            MethodId          = "$(Get-Value $method 'id')"
            # Phone numbers and email addresses are deliberately not exported.
            DisplayName       = "$(Get-Value $method 'displayName')"
            CreatedDateTime   = Get-CreatedDate $method
            LastUsedDateTime  = Format-GraphDate (Get-Value $method 'lastUsedDateTime')
            Platform          = $platform
            KeyStrength       = $keyStrength
            PasskeyType       = $passkeyType
            AttestationLevel  = $attestation
            Model             = $model
            AaGuid            = $aaGuid
            Assessment        = $assessment
        })
    }

    # Status precedence: one verified credential wins; an incomplete query never proves absence.
    if ($verified -gt 0) { $compliance = 'COMPLIANT' }
    elseif ($Query.Status -ne 'SUCCESS') { $compliance = 'QUERY FAILED' }
    elseif ($review -gt 0) { $compliance = 'REVIEW REQUIRED' }
    else { $compliance = 'NON-COMPLIANT' }

    if ($Query.Error) { $notes.Add($Query.Error) }
    if ($compliance -eq 'NON-COMPLIANT') {
        if (@($Query.Methods).Count -eq 0) { $notes.Add('No authentication methods returned') }
        $notes.Add('Certificate-based authentication is not listed by this API and was not assessed')
    }

    $complete = $Query.Status -eq 'SUCCESS'
    # FALSE is reported only when the query completed. Otherwise absence is UNKNOWN.
    $flag = { param([int]$count) if ($count -gt 0) { 'TRUE' } elseif ($complete) { 'FALSE' } else { 'UNKNOWN' } }
    $join = { param($list) (@($list) | Where-Object { $_ }) -join ';' }

    $knownPasskeys = @($passkeyTypes | Where-Object { $_ -in 'deviceBound', 'synced' }).Count
    $passkeyFlag = if ($knownPasskeys -gt 0) { 'TRUE' } elseif ($fido -gt 0 -or -not $complete) { 'UNKNOWN' } else { 'FALSE' }
    $macFlag = if ($platformMac -gt 0) { 'TRUE' } elseif ($platformOther -gt 0 -or -not $complete) { 'UNKNOWN' } else { 'FALSE' }

    $present = switch ($compliance) { 'COMPLIANT' { 'TRUE' } 'NON-COMPLIANT' { 'FALSE' } default { 'UNKNOWN' } }

    $other = (@($otherTypes) | Group-Object | Sort-Object Name |
        ForEach-Object { '{0}({1})' -f ($_.Name -replace 'AuthenticationMethod$', ''), $_.Count }) -join ';'

    $row = [pscustomobject][ordered]@{
        DisplayName                        = $User.DisplayName
        UserPrincipalName                  = $User.UserPrincipalName
        ObjectId                           = $User.Id
        FIDO2Registered                    = & $flag $fido
        PasskeyRegistered                  = $passkeyFlag
        WindowsHelloRegistered             = & $flag $hello
        ApplePSSORegistered                = $macFlag
        ApplePSSOKeyStrength               = & $join $macKs
        ApplePSSOPlatform                  = & $join $macPlatform
        OtherAuthenticationMethods         = $other
        TotalAuthenticationMethods         = $(if ($Query.Status -eq 'FAILED') { '' } else { @($Query.Methods).Count })
        PhishingResistantCredentialPresent = $present
        ComplianceStatus                   = $compliance
        QueryStatus                        = $Query.Status
        AssessmentNotes                    = (@($notes) | Select-Object -Unique) -join ' | '
        AccountEnabled                     = $User.AccountEnabled
        PasskeyTypes                       = & $join $passkeyTypes
        Fido2Models                        = & $join $models
        Fido2AttestationLevels             = & $join $attestations
        WindowsHelloKeyStrength            = & $join $helloKs
        ApplePSSODisplayName               = & $join $macName
        ApplePSSOCreatedDateTime           = & $join $macCreated
        ApplePSSODeviceName                = & $join $macDevName
        ApplePSSODeviceId                  = & $join $macDevId
        ApplePSSOSecureEnclave             = & $join $macEnclave
    }
    return @{ Row = $row; Methods = $methodRows.ToArray() }
}

#endregion

#region ---- Main ---------------------------------------------------------------------------------

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path
$script:LogPath = Join-Path $OutputDirectory 'Audit.log'
$script:BatchDelayMs = $MinBatchDelayMs

$script:VerifiedDevices = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
if ($SecureEnclaveVerifiedDevicesPath) {
    $list = @(Import-Csv -LiteralPath $SecureEnclaveVerifiedDevicesPath)
    if ($list.Count -eq 0 -or -not $list[0].PSObject.Properties['DeviceId']) {
        throw "The verified-device CSV must contain a 'DeviceId' column and at least one row."
    }
    foreach ($entry in $list) {
        if ($entry.DeviceId) { [void]$script:VerifiedDevices.Add($entry.DeviceId.Trim()) }
    }
    Write-AuditLog "Loaded $($script:VerifiedDevices.Count) externally verified Secure Enclave device IDs."
}

# Files carry a .partial suffix until the run completes, so an interrupted run is obvious.
$finalNames = @{
    All     = 'AllUsers.csv'
    NonComp = 'NonCompliantUsers.csv'
    Review  = 'InvestigationRequired.csv'
    Methods = 'MethodDetails.csv'
}
$paths = @{}
foreach ($key in $finalNames.Keys) {
    $paths[$key] = Join-Path $OutputDirectory ($finalNames[$key] + '.partial')
    $columns = if ($key -eq 'Methods') { $MethodColumns } else { $UserColumns }
    New-CsvFile -Path $paths[$key] -Columns $columns
}

$counts = @{ 'COMPLIANT' = 0; 'NON-COMPLIANT' = 0; 'REVIEW REQUIRED' = 0; 'QUERY FAILED' = 0 }
$connected = $false

try {
    # ---- Connect ----
    $connect = @{
        TenantId     = $TenantId
        ClientId     = $ClientId
        Environment  = $Environment
        ContextScope = 'Process'   # no token cache left for other sessions
        NoWelcome    = $true
    }
    if ($AuthMode -eq 'Certificate') {
        if (-not $CertificateThumbprint) { throw '-CertificateThumbprint is required with -AuthMode Certificate.' }
        $connect.CertificateThumbprint = $CertificateThumbprint
    }
    else {
        $scopes = @('User.Read.All', 'UserAuthenticationMethod.Read.All')
        if ($RequestDeviceReadScope) { $scopes += 'Device.Read.All' }
        $connect.Scopes = $scopes
        if ($UseDeviceCode) { $connect.UseDeviceAuthentication = $true }
    }
    Connect-MgGraph @connect
    $connected = $true

    $context = Get-MgContext
    $granted = @($context.Scopes)
    Write-AuditLog "Connected. Tenant=$($context.TenantId) AuthType=$($context.AuthType)"

    if (-not ($granted -match '^UserAuthenticationMethod\.(Read|ReadWrite)\.All$')) {
        throw 'The token lacks UserAuthenticationMethod.Read.All. Check permissions and admin consent.'
    }
    if (-not ($granted -match '^(User|Directory)\.(Read|ReadWrite)\.All$')) {
        throw 'The token lacks User.Read.All. Check permissions and admin consent.'
    }
    $writeScopes = @($granted -match 'ReadWrite')
    if ($writeScopes.Count -gt 0) {
        Write-AuditLog "The token carries write permissions this audit does not need: $($writeScopes -join ', '). Consider removing them from the app registration." WARN
    }

    # ---- Enumerate users ----
    Write-Progress -Activity 'Phishing-resistant authentication audit' -Status 'Retrieving enabled users'
    $enabled = @(Get-MgUser -All -PageSize 999 -Filter 'accountEnabled eq true' `
        -Property 'id', 'displayName', 'userPrincipalName', 'accountEnabled', 'userType')

    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $users = @($enabled | Where-Object { $_.UserType -eq 'Member' -and $seen.Add($_.Id) })
    $noType = @($enabled | Where-Object { -not $_.UserType })
    if ($noType.Count -gt 0) {
        Write-AuditLog "$($noType.Count) enabled accounts have no userType and are NOT assessed. IDs: $(($noType.Id) -join ', ')" WARN
    }
    if ($users.Count -eq 0) { throw 'No enabled member users were returned.' }

    if ($MaxUsers -gt 0 -and $users.Count -gt $MaxUsers) {
        Write-AuditLog "Pilot mode: assessing $MaxUsers of $($users.Count) users." WARN
        $users = @($users | Select-Object -First $MaxUsers)
    }
    Write-AuditLog "Enabled member users to assess: $($users.Count)"

    # ---- Assess ----
    $processed = 0
    $timer = [System.Diagnostics.Stopwatch]::StartNew()

    for ($offset = 0; $offset -lt $users.Count; $offset += $BatchSize) {
        $last = [math]::Min($offset + $BatchSize, $users.Count) - 1
        $chunk = @($users[$offset..$last])
        $results = Get-AuthMethodsBatch -Users $chunk

        # If every request in the first batch is refused, it is a setup problem. Stop early.
        if ($offset -eq 0) {
            $denied = @($results.Values | Where-Object { $_.HttpStatus -in 401, 403 })
            if ($denied.Count -eq $chunk.Count) {
                throw "Every request in the first batch was refused: $($denied[0].Error). Check admin consent and, for delegated sign-in, the Entra role (Global Reader)."
            }
        }

        $allRows = [System.Collections.Generic.List[object]]::new()
        $nonRows = [System.Collections.Generic.List[object]]::new()
        $revRows = [System.Collections.Generic.List[object]]::new()
        $detRows = [System.Collections.Generic.List[object]]::new()

        foreach ($user in $chunk) {
            try {
                $assessed = Get-UserAssessment -User $user -Query $results[$user.Id]
            }
            catch {
                Write-AuditLog "User $($user.Id): assessment error: $($_.Exception.Message)" ERROR
                $assessed = Get-UserAssessment -User $user -Query (New-QueryResult -Status 'FAILED' -ErrorText 'Assessment error; see Audit.log')
            }
            $row = $assessed.Row
            $counts[$row.ComplianceStatus]++
            $allRows.Add($row)
            if ($row.ComplianceStatus -eq 'NON-COMPLIANT') { $nonRows.Add($row) }
            if ($row.ComplianceStatus -in 'REVIEW REQUIRED', 'QUERY FAILED') { $revRows.Add($row) }
            foreach ($detail in $assessed.Methods) { $detRows.Add($detail) }
        }

        Add-CsvRows -Path $paths.All     -Rows $allRows.ToArray()
        Add-CsvRows -Path $paths.NonComp -Rows $nonRows.ToArray()
        Add-CsvRows -Path $paths.Review  -Rows $revRows.ToArray()
        Add-CsvRows -Path $paths.Methods -Rows $detRows.ToArray()

        $processed += $chunk.Count
        $remaining = [int]($timer.Elapsed.TotalSeconds / $processed * ($users.Count - $processed))
        Write-Progress -Activity 'Phishing-resistant authentication audit' `
            -Status "$processed of $($users.Count) users" `
            -PercentComplete ([int](100 * $processed / $users.Count)) -SecondsRemaining $remaining

        if ($processed -lt $users.Count) {
            Start-Sleep -Milliseconds $script:BatchDelayMs
            # Recover slowly after throttling.
            $script:BatchDelayMs = [int][math]::Max($MinBatchDelayMs, $script:BatchDelayMs * 0.9)
        }
    }
    Write-Progress -Activity 'Phishing-resistant authentication audit' -Completed

    foreach ($key in $finalNames.Keys) {
        Move-Item -LiteralPath $paths[$key] -Destination (Join-Path $OutputDirectory $finalNames[$key]) -Force
    }

    # ---- Summary ----
    $total = $users.Count
    $assessedCount = $total - $counts['QUERY FAILED']
    $summary = [pscustomobject][ordered]@{
        'Total enabled member users'              = $total
        'Total successfully assessed users'       = $assessedCount
        'Total compliant users'                   = $counts['COMPLIANT']
        'Total non-compliant users'               = $counts['NON-COMPLIANT']
        'Total requiring review'                  = $counts['REVIEW REQUIRED']
        'Total query failures'                    = $counts['QUERY FAILED']
        'Compliance % (of all users in scope)'    = [math]::Round(100 * $counts['COMPLIANT'] / $total, 2)
        'Compliance % (of successfully assessed)' = $(if ($assessedCount) { [math]::Round(100 * $counts['COMPLIANT'] / $assessedCount, 2) } else { 'n/a' })
        'Pilot run (-MaxUsers)'                   = ($MaxUsers -gt 0)
    }
    $summary | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputDirectory 'Summary.json') -Encoding utf8
    Write-AuditLog "Completed. $($summary | ConvertTo-Json -Compress)"

    $summary | Format-List | Out-Host
    Write-Host "Reports written to: $OutputDirectory"
    if ($counts['QUERY FAILED'] -gt 0) {
        Write-Warning "$($counts['QUERY FAILED']) users could not be queried. They are not counted as non-compliant; see Audit.log."
    }
}
catch {
    Write-AuditLog "Audit stopped: $($_.Exception.Message)" ERROR
    throw
}
finally {
    if ($connected) { Disconnect-MgGraph | Out-Null }
}

#endregion
