' Read-only audit of phishing-resistant credentials for enabled member users.
' Signs in with device code flow, using the Microsoft Graph PowerShell (Command Line Tools) app ID.
' Usage:  cscript //nologo Get-PhishResistantAudit.vbs [/max:25] [/tenant:contoso.onmicrosoft.com]
Option Explicit

Const CLIENT_ID = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
Const GRAPH = "https://graph.microsoft.com/v1.0"
Const SCOPES = "https://graph.microsoft.com/User.Read.All https://graph.microsoft.com/UserAuthenticationMethod.Read.All offline_access"
Const HEADER = "DisplayName,UserPrincipalName,ObjectId,AccountEnabled,FIDO2Registered,PasskeyRegistered,WindowsHelloRegistered,ApplePSSORegistered,ApplePSSOKeyStrength,ApplePSSOPlatform,OtherAuthenticationMethods,TotalAuthenticationMethods,PhishingResistantCredentialPresent,ComplianceStatus,QueryStatus,AssessmentNotes"

Dim authority, accessToken, refreshToken, tokenExpiry
Dim jsonText, jsonPos
Dim maxUsers, tenant, users, userId, i, total
Dim csvAll, csvNon, csvCheck, fso, outDir
Dim nCompliant, nNon, nReview, nFailed

If InStr(1, WScript.FullName, "cscript", vbTextCompare) = 0 Then
    WScript.Echo "Please run with cscript:  cscript //nologo " & WScript.ScriptName
    WScript.Quit 1
End If

maxUsers = 0
If WScript.Arguments.Named.Exists("max") Then maxUsers = CLng(WScript.Arguments.Named("max"))
tenant = "organizations"
If WScript.Arguments.Named.Exists("tenant") Then tenant = WScript.Arguments.Named("tenant")
authority = "https://login.microsoftonline.com/" & tenant & "/oauth2/v2.0/"

SignIn
Set users = GetUsers()
total = users.Count
If total = 0 Then Fail "No enabled member users were returned."

Set csvAll = NewCsv()
Set csvNon = NewCsv()
Set csvCheck = NewCsv()
nCompliant = 0 : nNon = 0 : nReview = 0 : nFailed = 0

i = 0
For Each userId In users.Keys
    i = i + 1
    WScript.StdOut.Write vbCr & "Auditing " & i & " of " & total
    AuditUser users(userId)
Next
WScript.StdOut.WriteLine

Set fso = CreateObject("Scripting.FileSystemObject")
outDir = fso.GetAbsolutePathName("AuthAudit_" & Year(Now) & Two(Month(Now)) & Two(Day(Now)) & "_" & _
         Two(Hour(Now)) & Two(Minute(Now)) & Two(Second(Now)))
fso.CreateFolder outDir
csvAll.SaveToFile outDir & "\AllUsers.csv", 2
csvNon.SaveToFile outDir & "\NonCompliant.csv", 2
csvCheck.SaveToFile outDir & "\Investigate.csv", 2

WScript.Echo ""
WScript.Echo "Enabled member users  : " & total
WScript.Echo "Successfully assessed : " & (total - nFailed)
WScript.Echo "Compliant             : " & nCompliant
WScript.Echo "Non-compliant         : " & nNon
WScript.Echo "Review required       : " & nReview
WScript.Echo "Query failed          : " & nFailed
WScript.Echo "Compliance %          : " & Round(100 * nCompliant / total, 2)
WScript.Echo "Reports saved to " & outDir

' ---------------------------------------------------------------- Audit

Sub AuditUser(user)
    Dim url, page, methods, m, problem, kind, strength, platform, passkey
    Dim nMethods, nFido, nPasskey, nHello, nWeakHello, nPsso, nMac, nSynced
    Dim pssoNames, pssoStrength, pssoPlatform, others, unknown
    Dim verified, review, status, present, query, notes, count, line

    nMethods = 0 : nFido = 0 : nPasskey = 0 : nHello = 0 : nWeakHello = 0
    nPsso = 0 : nMac = 0 : nSynced = 0
    pssoNames = "" : pssoStrength = "" : pssoPlatform = "" : others = "" : unknown = "" : problem = ""

    url = GRAPH & "/users/" & JStr(user, "id") & "/authentication/methods"
    Do While url <> ""
        If Not GraphGet(url, page, problem) Then Exit Do
        If Not page.Exists("value") Then
            problem = "Response had no value property"
            Exit Do
        End If
        methods = page("value")
        For Each m In methods
            nMethods = nMethods + 1
            kind = Replace(Replace(JStr(m, "@odata.type"), "#microsoft.graph.", ""), "AuthenticationMethod", "")
            strength = JStr(m, "keyStrength")
            Select Case kind
                Case "fido2"
                    nFido = nFido + 1
                    passkey = JStr(m, "passkeyType")
                    If passkey = "synced" Then nSynced = nSynced + 1
                    If passkey = "synced" Or passkey = "deviceBound" Then nPasskey = nPasskey + 1
                Case "windowsHelloForBusiness"
                    nHello = nHello + 1
                    If LCase(strength) <> "normal" Then nWeakHello = nWeakHello + 1
                Case "platformCredential"
                    nPsso = nPsso + 1
                    platform = JStr(m, "platform")
                    If LCase(platform) = "macos" Then nMac = nMac + 1
                    Append pssoNames, JStr(m, "displayName"), ", "
                    Append pssoStrength, strength, ";"
                    Append pssoPlatform, platform, ";"
                Case "password", "phone", "email", "microsoftAuthenticator", "passwordlessMicrosoftAuthenticator", _
                     "softwareOath", "hardwareOath", "temporaryAccessPass", "qrCodePin", "external"
                    Append others, kind, ";"
                Case Else
                    Append others, kind, ";"
                    Append unknown, kind, ", "
            End Select
        Next
        url = JStr(page, "@odata.nextLink")
    Loop

    ' A failed or incomplete query is never treated as "no credentials".
    verified = (nFido > 0) Or (nHello > nWeakHello)
    review = (nPsso > 0) Or (nWeakHello > 0) Or (unknown <> "")

    If problem <> "" Then
        status = "QUERY FAILED" : present = "UNKNOWN" : query = "FAILED" : count = ""
        nFailed = nFailed + 1
    Else
        query = "SUCCESS" : count = nMethods
        If verified Then
            status = "COMPLIANT" : present = "TRUE"
            nCompliant = nCompliant + 1
        ElseIf review Then
            status = "REVIEW REQUIRED" : present = "UNKNOWN"
            nReview = nReview + 1
        Else
            status = "NON-COMPLIANT" : present = "FALSE"
            nNon = nNon + 1
        End If
    End If

    notes = problem
    If nPsso > 0 Then Append notes, "Platform credential: Graph cannot confirm Secure Enclave (" & pssoNames & ")", " | "
    If nWeakHello > 0 Then Append notes, "Windows Hello key strength is not normal", " | "
    If nSynced > 0 Then Append notes, "Has a synced passkey (not device-bound)", " | "
    If unknown <> "" Then Append notes, "Unrecognised method: " & unknown, " | "

    line = Csv(JStr(user, "displayName")) & "," & Csv(JStr(user, "userPrincipalName")) & "," & _
           Csv(JStr(user, "id")) & "," & Csv("True") & "," & _
           Csv(Flag(nFido, problem)) & "," & Csv(Flag(nPasskey, problem)) & "," & _
           Csv(Flag(nHello, problem)) & "," & Csv(Flag(nMac, problem)) & "," & _
           Csv(pssoStrength) & "," & Csv(pssoPlatform) & "," & Csv(others) & "," & Csv(count) & "," & _
           Csv(present) & "," & Csv(status) & "," & Csv(query) & "," & Csv(notes)

    csvAll.WriteText line, 1
    If status = "NON-COMPLIANT" Then csvNon.WriteText line, 1
    If status = "REVIEW REQUIRED" Or status = "QUERY FAILED" Then csvCheck.WriteText line, 1
End Sub

Function GetUsers()
    Dim list, url, page, problem, u, items

    Set list = CreateObject("Scripting.Dictionary")
    url = GRAPH & "/users?$filter=accountEnabled%20eq%20true&$top=999" & _
          "&$select=id,displayName,userPrincipalName,accountEnabled,userType"
    WScript.Echo "Retrieving enabled users..."
    Do While url <> ""
        If Not GraphGet(url, page, problem) Then Fail "Could not list users: " & problem
        items = page("value")
        For Each u In items
            If LCase(JStr(u, "userType")) = "member" And Not list.Exists(JStr(u, "id")) Then
                If maxUsers = 0 Or list.Count < maxUsers Then list.Add JStr(u, "id"), u
            End If
        Next
        url = JStr(page, "@odata.nextLink")
        If maxUsers > 0 And list.Count >= maxUsers Then url = ""
    Loop
    Set GetUsers = list
End Function

' ---------------------------------------------------------------- Sign-in and HTTP

Sub SignIn()
    Dim code, reply, status, waitSeconds, deadline, body

    status = PostForm("devicecode", "client_id=" & CLIENT_ID & "&scope=" & UrlEncode(SCOPES), code)
    If status <> 200 Then Fail "Sign-in could not start: " & JStr(code, "error_description")

    WScript.Echo JStr(code, "message")
    waitSeconds = CLng(JStr(code, "interval"))
    deadline = DateAdd("s", CLng(JStr(code, "expires_in")), Now)
    body = "grant_type=" & UrlEncode("urn:ietf:params:oauth:grant-type:device_code") & _
           "&client_id=" & CLIENT_ID & "&device_code=" & UrlEncode(JStr(code, "device_code"))

    Do While Now < deadline
        WScript.Sleep waitSeconds * 1000
        status = PostForm("token", body, reply)
        If status = 200 Then
            SaveToken reply
            Exit Sub
        End If
        Select Case JStr(reply, "error")
            Case "authorization_pending"
            Case "slow_down"
                waitSeconds = waitSeconds + 5
            Case Else
                Fail "Sign-in failed: " & JStr(reply, "error_description")
        End Select
    Loop
    Fail "The sign-in code expired."
End Sub

Function RefreshAccess()
    Dim reply, status
    status = PostForm("token", "grant_type=refresh_token&client_id=" & CLIENT_ID & _
             "&refresh_token=" & UrlEncode(refreshToken) & "&scope=" & UrlEncode(SCOPES), reply)
    RefreshAccess = (status = 200)
    If status = 200 Then SaveToken reply
End Function

Sub SaveToken(reply)
    accessToken = JStr(reply, "access_token")
    If JStr(reply, "refresh_token") <> "" Then refreshToken = JStr(reply, "refresh_token")
    tokenExpiry = DateAdd("s", CLng(JStr(reply, "expires_in")), Now)
End Sub

Function PostForm(endpoint, body, ByRef reply)
    ' Used only for the sign-in service. Returns the HTTP status (0 = no response).
    Dim http, text, status

    status = 0 : text = "{}"
    On Error Resume Next
    Set http = CreateObject("MSXML2.ServerXMLHTTP.6.0")
    http.open "POST", authority & endpoint, False
    http.setRequestHeader "Content-Type", "application/x-www-form-urlencoded"
    http.send body
    If Err.Number = 0 Then
        status = http.status
        text = http.responseText
    End If
    Err.Clear
    On Error GoTo 0

    If Left(text, 1) <> "{" Then text = "{}"
    Set reply = ParseJson(text)
    PostForm = status
End Function

Function GraphGet(url, ByRef result, ByRef problem)
    ' GET only. Retries throttling and temporary errors.
    Dim attempt, http, status, text, retryAfter, waitSeconds

    GraphGet = False
    For attempt = 1 To 6
        If DateDiff("s", Now, tokenExpiry) < 300 Then RefreshAccess

        status = 0 : text = "" : retryAfter = ""
        On Error Resume Next
        Set http = CreateObject("MSXML2.ServerXMLHTTP.6.0")
        http.open "GET", url, False
        http.setRequestHeader "Authorization", "Bearer " & accessToken
        http.send
        If Err.Number = 0 Then
            status = http.status
            text = http.responseText
            retryAfter = http.getResponseHeader("Retry-After")
        End If
        Err.Clear
        On Error GoTo 0

        Select Case status
            Case 200
                Set result = ParseJson(text)
                problem = ""
                GraphGet = True
                Exit Function
            Case 401
                problem = "HTTP 401 unauthorized"
                If Not RefreshAccess() Then Exit Function
            Case 0, 408, 429, 500, 502, 503, 504
                problem = "HTTP " & status & " after retries"
                waitSeconds = 2 ^ attempt
                If IsNumeric(retryAfter) Then waitSeconds = CLng(retryAfter)
                If attempt < 6 Then WScript.Sleep waitSeconds * 1000
            Case Else
                problem = "HTTP " & status
                If status = 403 Then problem = problem & " forbidden (check consent and Entra role)"
                Exit Function
        End Select
    Next
End Function

' ---------------------------------------------------------------- Helpers

Sub Fail(message)
    WScript.Echo "ERROR: " & message
    WScript.Quit 1
End Sub

Sub Append(ByRef target, value, separator)
    If target <> "" Then target = target & separator
    target = target & value
End Sub

Function Flag(number, problem)
    If problem <> "" Then
        Flag = "UNKNOWN"
    ElseIf number > 0 Then
        Flag = "True"
    Else
        Flag = "False"
    End If
End Function

Function Two(number)
    Two = Right("0" & number, 2)
End Function

Function Csv(value)
    Csv = """" & Replace(CStr(value), """", """""") & """"
End Function

Function NewCsv()
    Dim stream, names, n, header_line
    Set stream = CreateObject("ADODB.Stream")
    stream.Type = 2
    stream.Charset = "utf-8"
    stream.Open
    names = Split(HEADER, ",")
    header_line = ""
    For Each n In names
        Append header_line, Csv(n), ","
    Next
    stream.WriteText header_line, 1
    Set NewCsv = stream
End Function

Function UrlEncode(text)
    ' ASCII input only (scopes and tokens).
    Dim k, c, out
    out = ""
    For k = 1 To Len(text)
        c = Mid(text, k, 1)
        If InStr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~", c) > 0 Then
            out = out & c
        Else
            out = out & "%" & Right("0" & Hex(Asc(c)), 2)
        End If
    Next
    UrlEncode = out
End Function

' ---------------------------------------------------------------- Minimal JSON reader

Function JStr(obj, key)
    ' String value of a property, or "" when missing, null or not a simple value.
    JStr = ""
    If Not obj.Exists(key) Then Exit Function
    If IsObject(obj(key)) Then Exit Function
    If IsArray(obj(key)) Then Exit Function
    If IsNull(obj(key)) Then Exit Function
    JStr = CStr(obj(key))
End Function

Function ParseJson(text)
    Dim root
    jsonText = text
    jsonPos = 1
    ParseValue root
    Set ParseJson = root
End Function

Sub SkipSpace()
    Do While jsonPos <= Len(jsonText)
        Select Case Mid(jsonText, jsonPos, 1)
            Case " ", vbTab, vbCr, vbLf
                jsonPos = jsonPos + 1
            Case Else
                Exit Do
        End Select
    Loop
End Sub

Sub ParseValue(ByRef out)
    SkipSpace
    Select Case Mid(jsonText, jsonPos, 1)
        Case "{"
            ParseObject out
        Case "["
            ParseArray out
        Case """"
            out = ParseString()
        Case "t"
            out = True
            jsonPos = jsonPos + 4
        Case "f"
            out = False
            jsonPos = jsonPos + 5
        Case "n"
            out = Null
            jsonPos = jsonPos + 4
        Case Else
            out = ParseNumber()
    End Select
End Sub

Sub ParseObject(ByRef out)
    Dim dict, key, item
    Set dict = CreateObject("Scripting.Dictionary")
    dict.CompareMode = 1
    jsonPos = jsonPos + 1
    Do
        SkipSpace
        If jsonPos > Len(jsonText) Then Fail "Incomplete JSON response."
        Select Case Mid(jsonText, jsonPos, 1)
            Case "}"
                Exit Do
            Case ","
                jsonPos = jsonPos + 1
            Case Else
                key = ParseString()
                SkipSpace
                jsonPos = jsonPos + 1
                item = Empty
                ParseValue item
                If dict.Exists(key) Then dict.Remove key
                dict.Add key, item
        End Select
    Loop
    jsonPos = jsonPos + 1
    Set out = dict
End Sub

Sub ParseArray(ByRef out)
    Dim list, item
    Set list = CreateObject("Scripting.Dictionary")
    jsonPos = jsonPos + 1
    Do
        SkipSpace
        If jsonPos > Len(jsonText) Then Fail "Incomplete JSON response."
        Select Case Mid(jsonText, jsonPos, 1)
            Case "]"
                Exit Do
            Case ","
                jsonPos = jsonPos + 1
            Case Else
                item = Empty
                ParseValue item
                list.Add list.Count, item
        End Select
    Loop
    jsonPos = jsonPos + 1
    out = list.Items
End Sub

Function ParseString()
    Dim result, quoteAt, chunk, slashAt, c
    result = ""
    jsonPos = jsonPos + 1
    Do
        quoteAt = InStr(jsonPos, jsonText, """")
        If quoteAt = 0 Then Fail "Incomplete JSON response."
        chunk = Mid(jsonText, jsonPos, quoteAt - jsonPos)
        slashAt = InStr(chunk, "\")
        If slashAt = 0 Then
            result = result & chunk
            jsonPos = quoteAt + 1
            Exit Do
        End If
        result = result & Left(chunk, slashAt - 1)
        jsonPos = jsonPos + slashAt - 1
        c = Mid(jsonText, jsonPos + 1, 1)
        jsonPos = jsonPos + 2
        Select Case c
            Case "n"
                result = result & vbLf
            Case "r"
                result = result & vbCr
            Case "t"
                result = result & vbTab
            Case "b"
                result = result & Chr(8)
            Case "f"
                result = result & Chr(12)
            Case "u"
                result = result & ChrW(CLng("&H" & Mid(jsonText, jsonPos, 4)))
                jsonPos = jsonPos + 4
            Case Else
                result = result & c
        End Select
    Loop
    ParseString = result
End Function

Function ParseNumber()
    Dim start
    start = jsonPos
    Do While jsonPos <= Len(jsonText)
        If InStr("+-0123456789.eE", Mid(jsonText, jsonPos, 1)) = 0 Then Exit Do
        jsonPos = jsonPos + 1
    Loop
    If jsonPos = start Then Fail "Unexpected response format."
    ParseNumber = Mid(jsonText, start, jsonPos - start)
End Function
