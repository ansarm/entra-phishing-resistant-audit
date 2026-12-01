# Phishing-resistant authentication audit

Read-only audit of enabled member users in Microsoft Entra ID who have no registered phishing-resistant credential.

**These scripts have not been executed against a tenant or syntax-checked by their interpreters.** Test with a small pilot (`-MaxUsers 25` or `/max:25`) and verify the results before relying on them.

| Script | Sign-in | Notes |
|---|---|---|
| `Get-PhishResistantAudit.ps1` | Interactive (WAM on Windows) | Short version. Start here |
| `Invoke-PhishingResistantAuthAudit.ps1` | Delegated or certificate, custom app registration | Batching, retries, logging, Mac device checks |
| `Get-PhishResistantAudit.vbs` | Device code, Microsoft Graph PowerShell app ID | For `cscript`. Device code flow is often blocked, and VBScript is being retired from Windows |

Quick start for the short version:

```powershell
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users -Scope CurrentUser
./Get-PhishResistantAudit.ps1 -MaxUsers 25
```

All three need `User.Read.All` and `UserAuthenticationMethod.Read.All` with admin consent. Delegated sign-in also needs an Entra role such as Global Reader. Reports list accounts with weak authentication: do not commit them to a repository.

Sections 2 to 7 below describe `Invoke-PhishingResistantAuthAudit.ps1`. Documentation was checked on 30 November 2026.

## 1. Read this before relying on the numbers

| Limitation | Effect |
|---|---|
| Graph has no property showing whether a Mac platform credential is Secure Enclave-backed | Such credentials are `REVIEW REQUIRED` unless external evidence is supplied (full script only) |
| Certificate-based authentication (CBA) is not a method type returned by this API | Users who rely only on multifactor CBA or smart cards show as `NON-COMPLIANT`. Check them separately |
| Registration is not usability | A lost key or a wiped device can still be registered |
| Registration is not enforcement | Use Conditional Access with an authentication strength to require phishing-resistant sign-in |
| Microsoft [advises against](https://learn.microsoft.com/en-us/graph/api/resources/authenticationmethods-overview?view=graph-rest-1.0) iterating all users through these APIs for auditing, and points to usage reports (beta) | These scripts iterate in order to read actual per-user credentials. Expect long runs and possible throttling in large tenants |
| Enabled member accounts include things that are not people | Shared mailboxes, room accounts, sync and break-glass accounts will appear. Cross-tenant users with `userType` Member are also included |

## 2. Prerequisites

PowerShell 7.2 or later, and two modules:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Install-Module Microsoft.Graph.Users          -Scope CurrentUser
```

| Cmdlet | Module |
|---|---|
| `Connect-MgGraph`, `Get-MgContext`, `Invoke-MgGraphRequest`, `Disconnect-MgGraph` | Microsoft.Graph.Authentication |
| `Get-MgUser` | Microsoft.Graph.Users |

Authentication methods are read with `Invoke-MgGraphRequest` so the raw `@odata.type` and JSON batching are available. `Microsoft.Graph.Identity.SignIns` is not needed.

## 3. App registration

In the Entra admin center, go to **App registrations > New registration** and choose *Accounts in this organizational directory only*. Use one registration per flow, so the interactive app never holds application permissions.

### Option A: interactive (delegated)

1. **Authentication > Add a platform > Mobile and desktop applications**. Add the redirect URI `http://localhost`.
2. For Windows sign-in through WAM, also add `ms-appx-web://Microsoft.AAD.BrokerPlugin/<client-id>`.
3. Only if you will use `-UseDeviceCode`, enable **Allow public client flows**. Many tenants block device code flow, which is itself phishable.
4. **API permissions > Microsoft Graph > Delegated**: add `User.Read.All` and `UserAuthenticationMethod.Read.All`.
5. Select **Grant admin consent**.
6. The signed-in user also needs an Entra role. **Global Reader** is the right choice. Authentication Administrator and Privileged Authentication Administrator also work but can change credentials.

### Option B: certificate (app-only)

1. Create a certificate on the machine that will run the audit (Windows):

```powershell
$cert = New-SelfSignedCertificate -Subject 'CN=PhishResistantAudit' `
    -CertStoreLocation 'Cert:\CurrentUser\My' -KeyExportPolicy NonExportable `
    -KeyLength 2048 -KeyAlgorithm RSA -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(1)
Export-Certificate -Cert $cert -FilePath .\PhishResistantAudit.cer
$cert.Thumbprint
```

2. **Certificates & secrets > Certificates**: upload the `.cer` file.
3. **API permissions > Microsoft Graph > Application**: add `User.Read.All` and `UserAuthenticationMethod.Read.All`.
4. Select **Grant admin consent** (needs Privileged Role Administrator or Global Administrator for Graph application permissions).

For a scheduled run, the certificate must be in the store of the account that runs the task.

### Are those two permissions enough?

Yes, for both flows, according to the documentation.

- `UserAuthenticationMethod.Read.All` is the least privileged permission for [listing another user's methods](https://learn.microsoft.com/en-us/graph/api/authentication-list-methods?view=graph-rest-1.0), delegated or application.
- `User.Read.All` covers [listing users](https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0). `User.ReadBasic.All` does not return the properties needed to filter.
- The documentation does not say whether `$expand=device` needs more. If `ApplePSSODeviceId` is empty for Mac users, add `Device.Read.All` and, for delegated runs, pass `-RequestDeviceReadScope`.

## 4. Running it

```powershell
# Pilot: 25 users, interactive
./Invoke-PhishingResistantAuthAudit.ps1 -TenantId '<tenant-id>' -ClientId '<client-id>' -MaxUsers 25

# Full run, app-only
./Invoke-PhishingResistantAuthAudit.ps1 -TenantId '<tenant-id>' -ClientId '<client-id>' `
    -AuthMode Certificate -CertificateThumbprint '<thumbprint>' -OutputDirectory 'C:\Audit\Run1'

# With external Secure Enclave evidence
./Invoke-PhishingResistantAuthAudit.ps1 -TenantId '<tenant-id>' -ClientId '<client-id>' `
    -SecureEnclaveVerifiedDevicesPath .\verified-macs.csv
```

In the pilot, include accounts you know have a FIDO2 key, Windows Hello and Mac Platform SSO if you can, and compare the results with each user's authentication methods page. `-MaxUsers` takes the first N users returned, so you may need a larger N.

### Verified Mac list

```csv
DeviceId
3f2b8c1e-0000-0000-0000-000000000001
```

Use Entra device IDs. Include a Mac only if you have confirmed it registered with **UserSecureEnclaveKey**. An assigned MDM profile shows intent; confirm on the device where you can. The list is your attestation, and the report labels it that way.

### Output

| File | Content |
|---|---|
| `AllUsers.csv` | One row per user |
| `NonCompliantUsers.csv` | `NON-COMPLIANT` only |
| `InvestigationRequired.csv` | `REVIEW REQUIRED` and `QUERY FAILED` |
| `MethodDetails.csv` | One row per registered method |
| `Summary.json` | Totals and percentages |
| `Audit.log` | Warnings and errors |

CSV files keep a `.partial` suffix if a run does not finish. There is no resume; rerun it. The reports show who lacks strong authentication, so restrict access to the folder.

## 5. Classification logic

| Method (`@odata.type`) | Treatment |
|---|---|
| `fido2AuthenticationMethod` | Qualifies, whether `deviceBound` or `synced`. Binding and attestation are noted |
| `windowsHelloForBusinessAuthenticationMethod` | Qualifies if `keyStrength` is `normal`; `weak` or `unknown` goes to review |
| `platformCredentialAuthenticationMethod` | Review, unless platform is `macOS`, `keyStrength` is `normal` **and** the device is on your verified list |
| password, phone (SMS and voice), email, Microsoft Authenticator, software OATH, Temporary Access Pass, QR code PIN, external method | Does not qualify |
| Any unrecognised type | Review |

Status is decided in this order:

1. At least one verified credential: `COMPLIANT`.
2. Otherwise, query failed or incomplete: `QUERY FAILED`.
3. Otherwise, something needs review: `REVIEW REQUIRED`.
4. Otherwise: `NON-COMPLIANT`.

Two choices here are stricter than Microsoft's own. The built-in [phishing-resistant MFA strength](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths) accepts "Windows Hello for Business or platform credential" without the key strength or Secure Enclave tests above. The documentation also does not define what `weak` means for these keys.

### Four different properties

| Property | What the report can say |
|---|---|
| Registered | Yes, for every type the API returns |
| Phishing-resistant | FIDO2: yes by protocol. Windows Hello: yes when strength is `normal` (this script's rule). Mac platform credential: not established by Graph alone |
| Device-bound | FIDO2: `passkeyType`. Others: not reported by a property |
| Hardware-backed | Not reported by any property. `attestationLevel = attested` helps identify the authenticator, but you must check the model or AAGUID against the vendor or FIDO metadata |

### Column meanings

- `FIDO2Registered`: any FIDO2 method. This covers security keys and every kind of passkey.
- `PasskeyRegistered`: `TRUE` when a FIDO2 method reports a `passkeyType`. It will usually match `FIDO2Registered`. Graph has no property that separates a security key from other device-bound passkeys; see `Fido2Models`.
- `UNKNOWN`: the script could not establish the answer. It is never treated as `FALSE`.
- `Compliance % (of all users in scope)`: compliant divided by all users, so reviews and failures count against it.

## 6. What was verified

**Can Graph distinguish Secure Enclave from password-based Platform SSO?** Not through any documented property. The [resource](https://learn.microsoft.com/en-us/graph/api/resources/platformcredentialauthenticationmethod?view=graph-rest-1.0) has `id`, `displayName`, `createdDateTime`, `keyStrength`, `platform` and a `device` relationship. Microsoft describes [Platform Credential for macOS](https://learn.microsoft.com/en-us/entra/identity/devices/macos-psso) as a Secure Enclave-backed key, and its [architecture article](https://learn.microsoft.com/en-us/entra/identity/devices/macos-platform-sso-architecture) says the Password method is not phishing-resistant. No explicit statement was found that the Password method can never create a platform credential object, so the script does not infer it. A Password-method Mac may simply show no qualifying method.

**Does app-only work for each resource?** The list-all call supports application permissions, and the platform credential list and get pages list them too. The per-type permission pages for the other resources were not checked. `/me` does not support app-only, and the script does not use it.

**Which properties exist?**

| Resource | Properties used |
|---|---|
| FIDO2 | `displayName`, `createdDateTime`, `lastUsedDateTime`, `model`, `aaGuid`, `attestationLevel`, `passkeyType` |
| Windows Hello | `displayName`, `createdDateTime`, `lastUsedDateTime`, `keyStrength` |
| Platform credential | `displayName`, `createdDateTime`, `keyStrength`, `platform`, `device` |

Some Microsoft response examples show `creationDateTime` instead of `createdDateTime`. The script reads either.

## 7. Reliability and performance

- Users are listed once with `Get-MgUser -All` and de-duplicated by ID.
- Methods are requested 20 users per [JSON batch](https://learn.microsoft.com/en-us/graph/json-batching), one batch at a time. Each item is throttled and retried individually.
- HTTP 408, 429, 500, 502, 503, 504 and connection errors are retried, using `Retry-After` when present and exponential backoff otherwise.
- After a 429, the delay between batches increases, then recovers gradually.
- Each user with a platform credential costs one extra request for the device.
- No published throttling figure specific to these APIs was found, so there is no run-time estimate. Time the pilot.
- The only `POST` is to `/v1.0/$batch`, and every request inside it is a `GET`.

## 8. Example output (fictional data)

Required columns only; the file also has the additional columns after `AssessmentNotes`.

```csv
"DisplayName","UserPrincipalName","ObjectId","FIDO2Registered","PasskeyRegistered","WindowsHelloRegistered","ApplePSSORegistered","ApplePSSOKeyStrength","ApplePSSOPlatform","OtherAuthenticationMethods","TotalAuthenticationMethods","PhishingResistantCredentialPresent","ComplianceStatus","QueryStatus","AssessmentNotes"
"Alex Example","alex@contoso.example","00000000-0000-0000-0000-000000000001","TRUE","TRUE","FALSE","FALSE","","","microsoftAuthenticator(1);password(1)","3","TRUE","COMPLIANT","SUCCESS",""
"Sam Example","sam@contoso.example","00000000-0000-0000-0000-000000000002","FALSE","FALSE","FALSE","TRUE","normal","macOS","password(1)","2","UNKNOWN","REVIEW REQUIRED","SUCCESS","Graph does not expose whether this platform credential is Secure Enclave-backed"
"Riley Example","riley@contoso.example","00000000-0000-0000-0000-000000000003","FALSE","FALSE","FALSE","FALSE","","","password(1);phone(1)","2","FALSE","NON-COMPLIANT","SUCCESS","Certificate-based authentication is not listed by this API and was not assessed"
"Jordan Example","jordan@contoso.example","00000000-0000-0000-0000-000000000004","UNKNOWN","UNKNOWN","UNKNOWN","UNKNOWN","","","","","UNKNOWN","QUERY FAILED","FAILED","HTTP 403 accessDenied: (message from Graph)"
```

Summary for those four users:

| Measure | Value |
|---|---|
| Total enabled member users | 4 |
| Successfully assessed | 3 |
| Compliant | 1 |
| Non-compliant | 1 |
| Requiring review | 1 |
| Query failures | 1 |
| Compliance % (all in scope) | 25 |
| Compliance % (successfully assessed) | 33.33 |

## 9. Microsoft references

### Endpoints used

| Endpoint (v1.0) | Reference |
|---|---|
| `GET /users` | https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0 |
| `GET /users/{id}/authentication/methods` | https://learn.microsoft.com/en-us/graph/api/authentication-list-methods?view=graph-rest-1.0 |
| `GET /users/{id}/authentication/platformCredentialMethods/{id}?$expand=device` | https://learn.microsoft.com/en-us/graph/api/platformcredentialauthenticationmethod-get?view=graph-rest-1.0 |
| `POST /$batch` (wraps GETs) | https://learn.microsoft.com/en-us/graph/json-batching |

### Authentication method types

- Overview, covering all the types including the non-qualifying ones: https://learn.microsoft.com/en-us/graph/api/resources/authenticationmethods-overview?view=graph-rest-1.0
- FIDO2: https://learn.microsoft.com/en-us/graph/api/resources/fido2authenticationmethod?view=graph-rest-1.0
- Windows Hello for Business: https://learn.microsoft.com/en-us/graph/api/resources/windowshelloforbusinessauthenticationmethod?view=graph-rest-1.0
- Platform credential: https://learn.microsoft.com/en-us/graph/api/resources/platformcredentialauthenticationmethod?view=graph-rest-1.0
- Platform credential list (permissions): https://learn.microsoft.com/en-us/graph/api/platformcredentialauthenticationmethod-list?view=graph-rest-1.0

`passwordlessMicrosoftAuthenticator` and `hardwareOath` are not in the v1.0 overview. The script lists them as non-qualifying in case they appear.

### Other

- Connecting with PowerShell: https://learn.microsoft.com/en-us/powershell/microsoftgraph/authentication-commands?view=graph-powershell-1.0
- Authentication strengths: https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths
- macOS Platform SSO: https://learn.microsoft.com/en-us/entra/identity/devices/macos-psso
- Platform SSO architecture: https://learn.microsoft.com/en-us/entra/identity/devices/macos-platform-sso-architecture
- Throttling limits: https://learn.microsoft.com/en-us/graph/throttling-limits (only partly read)

### Not confirmed in this review

- The cmdlet reference pages for `Get-MgUser`, `Get-MgContext` and `Disconnect-MgGraph` were not opened. Confirm availability with `Get-Command Get-MgUser, Invoke-MgGraphRequest, Connect-MgGraph`.
- The `userType` property is filtered in PowerShell, not in the Graph query. Accounts with no `userType` are logged and not assessed.
