#Requires -Version 5.1
<#
.SYNOPSIS
    MailRouter Executor -> Message Router: send a mail (or a custom text) as a popup to users / groups.

.DESCRIPTION
    For the mailrouter-executor: reads the job's mail.json and the parameters of the MailRouter rule and calls
    mrsend.exe. Subject and text are passed in a UTF-8 JSON file (mrsend --message-file) - so multi-line texts,
    quotes, umlauts and special characters arrive unchanged. On the client the subject appears in the title bar
    of the popup window, below it sender, time, severity and the text - like a small mail.

    Values (the first available source wins in each case):
      Recipient    -To        | params.to        | MRX_PARAM_TO          (required: UPN and/or @group, separated by , or ;)
      Subject      -Title     | params.title     | subject of the mail
      Text         -Text      | params.text      | field "Message" of the rule | text of the mail (mail.body)
      Severity     -Severity  | params.severity  | LOW              (LOW, MEDIUM, HIGH, CRITICAL)
      Display time -Timeout   | params.timeout   | 0                (seconds; 0 = until the user confirms)
      Sender       -From      | params.from      | sender of the mail (name <address>)
      Format       -Format    | params.format    | "markup" for custom text / Message, else "plain" (mail text unformatted)
      Wait         -Wait      | params.wait      | 0                (seconds to wait until the message has been delivered)
      Header lines -MailHeader | params.mail_header | false         (put From / Received / Subject above the mail text)

    The executor's config.yaml:
      commands:
        popup:
          powershell: scripts/send-popup.ps1
          args: ["-Json", "{json}"]
          timeout: 60

    In the MailRouter rule (action "executor", command "popup"), Extra JSON for example:
      {"params": {"to": "@it", "severity": "HIGH", "timeout": "0"}}
      {"params": {"to": "max.mustermann@hego.de", "title": "New order {searchregex1}",
                  "text": "**Order received**\nCustomer: {sender}\nSubject: {subject}", "severity": "MEDIUM", "timeout": "120"}}
    Instead of params.text, the field "Message" of the executor action in MailRouter works too (multi-line, with
    placeholders) - then {"params": {"to": "@it"}} in the Extra JSON is enough.

    mrsend.exe is searched for in: -MrSend, environment variable MR_SEND, next to this script, in the subfolder
    "MessageRouter" of %ProgramFiles%, in the PATH. Server and sender name are best put in mrsend.json next to mrsend.exe.

    First call: mrsend registers with the server (as the account of the executor service, usually LocalSystem) and
    the script ends with exit code 3. Run "MessageRouterServer approve <ID>" once on the server - the ID is shown
    in the output (the job's stdout.txt / stderr.txt or the MailRouter log). After that, messages are sent.

    Test by hand (without the executor):
      powershell -NoProfile -ExecutionPolicy Bypass -File .\send-popup.ps1 -To max@hego.de -Title "Test" -Text "Line 1`nLine 2"
      powershell -NoProfile -ExecutionPolicy Bypass -File .\send-popup.ps1 -Json C:\Temp\mail.json -To @it

    Exit codes (from mrsend): 0 sent · 1 invalid usage · 2 error / server unreachable ·
    3 sender not approved yet · 4 not delivered in time (only with -Wait)
#>
param(
    [string]$Json,           # the job's mail.json ({json})
    [string]$To,
    [string]$Title,
    [string]$Text,
    [string]$Severity,
    [string]$Timeout,
    [string]$From,
    [string]$Format,
    [string]$Wait,
    [string]$MailHeader,
    [string]$MrSend,         # path to mrsend.exe
    [string]$Server,         # optional, else mrsend.json / DNS name "messagerouter"
    [string]$SenderName      # optional: name of the sender on the server (default: mrsend.json or account@computer)
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }

function Get-Value {
    # first non-empty value
    foreach ($v in $args) { if ($null -ne $v -and "$v".Trim() -ne '') { return "$v" } }
    return ''
}

function Test-True([string]$v) { return $v -and ($v.Trim().ToLowerInvariant() -in 'true', 'yes', 'ja', '1', 'on') }

# --------------------------------------------------------------------------------------- read the job data
$data = $null
if (-not $Json -and $env:MRX_JSON) { $Json = $env:MRX_JSON }
if ($Json) {
    if (-not (Test-Path -LiteralPath $Json)) { Write-Error "mail.json not found: $Json"; exit 1 }
    $data = Get-Content -LiteralPath $Json -Raw -Encoding UTF8 | ConvertFrom-Json
}
$p = if ($data -and $data.params) { $data.params } else { [pscustomobject]@{} }
$mail = if ($data -and $data.mail) { $data.mail } else { [pscustomobject]@{} }

function Get-Param([string]$name) {
    $v = $p.PSObject.Properties[$name]
    if ($v -and "$($v.Value)".Trim() -ne '') { return "$($v.Value)" }
    $envName = 'MRX_PARAM_' + ($name.ToUpperInvariant() -replace '[^A-Z0-9_]', '_')
    $e = [Environment]::GetEnvironmentVariable($envName)
    if ($e) { return $e }
    return ''
}

$to = Get-Value $To (Get-Param 'to')
if (-not $to) {
    Write-Error "No recipient: specify parameter 'to' in the MailRouter rule ({""params"": {""to"": ""@group""}}) or -To."
    exit 1
}

# own text: -Text / params.text, else the "Message" field of the MailRouter rule (placeholders already filled in)
$ownText = Get-Value $Text (Get-Param 'text') $mail.message $env:MRX_MESSAGE
$mailSender = Get-Value $mail.sender $env:MRX_SENDER
$mailSenderName = Get-Value $mail.sender_name $env:MRX_SENDER_NAME
$fromDefault = if ($mailSender) { if ($mailSenderName -and $mailSenderName -ne $mailSender) { "$mailSenderName <$mailSender>" } else { $mailSender } } else { '' }

$title = Get-Value $Title (Get-Param 'title') $mail.subject $env:MRX_SUBJECT
$body = Get-Value $ownText $mail.body
$format = Get-Value $Format (Get-Param 'format') $(if ($ownText) { 'markup' } else { 'plain' })
if (-not $body) { $body = if ($title) { $title } else { '(no text)' } }

# optional: mail header above the text
if (Test-True (Get-Value $MailHeader (Get-Param 'mail_header'))) {
    $received = Get-Value $mail.received $env:MRX_RECEIVED
    $lines = @()
    if ($fromDefault) { $lines += "From: $fromDefault" }
    if ($received) { try { $lines += 'Received: ' + ([datetime]$received).ToString('dd.MM.yyyy HH:mm') } catch { $lines += "Received: $received" } }
    if ($mail.subject) { $lines += "Subject: $($mail.subject)" }
    if ($lines.Count -gt 0) {
        $sep = if ($format -eq 'markup') { "`n---`n" } else { "`n" + ('-' * 40) + "`n" }
        $body = ($lines -join "`n") + $sep + $body
    }
}

# keep below the server limit (default 8000 characters)
$max = 7900
if ($body.Length -gt $max) { $body = $body.Substring(0, $max) + "`n[…truncated]" }
$body = $body -replace "`r`n", "`n"

$message = [ordered]@{
    to       = @($to -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    title    = $title
    text     = $body
    severity = (Get-Value $Severity (Get-Param 'severity') 'LOW').ToUpperInvariant()
    timeout  = [int](Get-Value $Timeout (Get-Param 'timeout') '0')
    from     = (Get-Value $From (Get-Param 'from') $fromDefault)
    format   = $format
}
$waitSec = [int](Get-Value $Wait (Get-Param 'wait') '0')
if ($waitSec -gt 0) { $message.wait = $waitSec }

# --------------------------------------------------------------------------------------- find mrsend.exe
$candidates = @(
    $MrSend, $env:MR_SEND,
    (Join-Path $PSScriptRoot 'mrsend.exe'),
    (Join-Path $env:ProgramFiles 'MessageRouter\mrsend.exe')
) | Where-Object { $_ }
$exe = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $exe) { $cmd = Get-Command mrsend.exe -ErrorAction SilentlyContinue; if ($cmd) { $exe = $cmd.Source } }
if (-not $exe) { Write-Error "mrsend.exe not found (searched: $($candidates -join ', '), PATH). Specify -MrSend or MR_SEND."; exit 1 }

# --------------------------------------------------------------------------------------- send
$dir = if ($data -and $Json) { Split-Path -Parent (Resolve-Path -LiteralPath $Json).ProviderPath } else { [IO.Path]::GetTempPath() }
$msgFile = Join-Path $dir ("popup-" + [guid]::NewGuid().ToString('N') + '.json')
[IO.File]::WriteAllText($msgFile, ($message | ConvertTo-Json -Depth 4), [System.Text.UTF8Encoding]::new($false))

$argList = @('send', '--message-file', $msgFile)
if ($Server) { $argList += @('--server', $Server) }
if ($SenderName) { $argList += @('--name', $SenderName) }

try {
    # Windows PowerShell 5.1 turns stderr lines of a native program into errors - with 'Stop' that would abort here
    $ErrorActionPreference = 'Continue'
    $output = & $exe @argList 2>&1
    $code = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = 'Stop'
    if (-not $data) { Remove-Item -LiteralPath $msgFile -ErrorAction SilentlyContinue }   # in the job folder it stays for reference
}
foreach ($line in $output) { if ($line -is [System.Management.Automation.ErrorRecord]) { [Console]::Error.WriteLine($line.ToString()) } else { Write-Output $line } }
if ($code -ne 0) { [Console]::Error.WriteLine("mrsend exited with exit code $code") }
exit $code
