#Requires -Version 5.1
<#
.SYNOPSIS
    MailRouter Executor -> Message Router: eine Mail (oder einen eigenen Text) als Popup an Benutzer / Gruppen senden.

.DESCRIPTION
    Für den mailrouter-executor: liest mail.json des Jobs und die Parameter der MailRouter-Regel und ruft mrsend.exe
    auf. Betreff und Text werden über eine UTF-8-JSON-Datei übergeben (mrsend --message-file) - mehrzeilige Texte,
    Anführungszeichen, Umlaute und Sonderzeichen kommen so unverändert an. Der Betreff erscheint beim Client in der
    Titelleiste des Popup-Fensters, darunter Absender, Zeit, Schweregrad und der Text - wie eine kleine Mail.

    Werte (jeweils die erste vorhandene Quelle gewinnt):
      Empfänger    -To        | params.to        | MRX_PARAM_TO          (Pflicht: UPN und/oder @Gruppe, mit , oder ; getrennt)
      Betreff      -Title     | params.title     | Betreff der Mail
      Text         -Text      | params.text      | Feld "Message" der Regel | Text der Mail (mail.body)
      Schweregrad  -Severity  | params.severity  | LOW              (LOW, MEDIUM, HIGH, CRITICAL)
      Anzeigedauer -Timeout   | params.timeout   | 0                (Sekunden; 0 = bis der Benutzer bestätigt)
      Absender     -From      | params.from      | Absender der Mail (Name <Adresse>)
      Format       -Format    | params.format    | "markup" bei eigenem Text / Message, sonst "plain" (Mailtext unformatiert)
      Warten       -Wait      | params.wait      | 0                (Sekunden warten, bis die Nachricht angekommen ist)
      Kopfzeilen   -MailHeader | params.mail_header | false         (Von / Empfangen / Betreff über den Mailtext setzen)

    config.yaml des Executors:
      commands:
        popup:
          powershell: scripts/send-popup.ps1
          args: ["-Json", "{json}"]
          timeout: 60

    In der MailRouter-Regel (Aktion "executor", Befehl "popup"), Extra JSON zum Beispiel:
      {"params": {"to": "@it", "severity": "HIGH", "timeout": "0"}}
      {"params": {"to": "max.mustermann@hego.de", "title": "Neue Bestellung {searchregex1}",
                  "text": "**Bestellung eingegangen**\nKunde: {sender}\nBetreff: {subject}", "severity": "MEDIUM", "timeout": "120"}}
    Statt params.text geht auch das Feld "Message" der Executor-Aktion in MailRouter (mehrzeilig, mit Platzhaltern) -
    dann reicht im Extra JSON {"params": {"to": "@it"}}.

    mrsend.exe wird gesucht: -MrSend, Umgebungsvariable MR_SEND, neben diesem Skript, im Unterordner "MessageRouter"
    von %ProgramFiles%, im PATH. Server und Sender-Name stehen am einfachsten in mrsend.json neben mrsend.exe.

    Erster Aufruf: mrsend registriert sich beim Server (als das Konto des Executor-Dienstes, meist LocalSystem) und
    das Skript endet mit Exit-Code 3. Auf dem Server einmal "MessageRouterServer approve <ID>" ausführen - die ID
    steht in der Ausgabe (stdout.txt / stderr.txt des Jobs bzw. im MailRouter-Log). Danach wird gesendet.

    Von Hand testen (ohne Executor):
      powershell -NoProfile -ExecutionPolicy Bypass -File .\send-popup.ps1 -To max@hego.de -Title "Test" -Text "Zeile 1`nZeile 2"
      powershell -NoProfile -ExecutionPolicy Bypass -File .\send-popup.ps1 -Json C:\Temp\mail.json -To @it

    Exit-Codes (von mrsend): 0 gesendet · 1 Aufruf falsch · 2 Fehler / Server nicht erreichbar ·
    3 Sender noch nicht bestätigt · 4 nicht rechtzeitig zugestellt (nur mit -Wait)
#>
param(
    [string]$Json,           # mail.json des Jobs ({json})
    [string]$To,
    [string]$Title,
    [string]$Text,
    [string]$Severity,
    [string]$Timeout,
    [string]$From,
    [string]$Format,
    [string]$Wait,
    [string]$MailHeader,
    [string]$MrSend,         # Pfad zu mrsend.exe
    [string]$Server,         # optional, sonst mrsend.json / DNS-Name "messagerouter"
    [string]$SenderName      # optional: Name des Senders beim Server (Standard: mrsend.json oder konto@rechner)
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
    if (-not (Test-Path -LiteralPath $Json)) { Write-Error "mail.json nicht gefunden: $Json"; exit 1 }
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
    Write-Error "Kein Empfänger: Parameter 'to' in der MailRouter-Regel ({""params"": {""to"": ""@gruppe""}}) oder -To angeben."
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
if (-not $body) { $body = if ($title) { $title } else { '(kein Text)' } }

# optional: mail header above the text
if (Test-True (Get-Value $MailHeader (Get-Param 'mail_header'))) {
    $received = Get-Value $mail.received $env:MRX_RECEIVED
    $lines = @()
    if ($fromDefault) { $lines += "Von: $fromDefault" }
    if ($received) { try { $lines += 'Empfangen: ' + ([datetime]$received).ToString('dd.MM.yyyy HH:mm') } catch { $lines += "Empfangen: $received" } }
    if ($mail.subject) { $lines += "Betreff: $($mail.subject)" }
    if ($lines.Count -gt 0) {
        $sep = if ($format -eq 'markup') { "`n---`n" } else { "`n" + ('-' * 40) + "`n" }
        $body = ($lines -join "`n") + $sep + $body
    }
}

# keep below the server limit (default 8000 characters)
$max = 7900
if ($body.Length -gt $max) { $body = $body.Substring(0, $max) + "`n[…gekürzt]" }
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
if (-not $exe) { Write-Error "mrsend.exe nicht gefunden (gesucht: $($candidates -join ', '), PATH). -MrSend oder MR_SEND angeben."; exit 1 }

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
if ($code -ne 0) { [Console]::Error.WriteLine("mrsend beendet mit Exit-Code $code") }
exit $code
