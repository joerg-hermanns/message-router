# Alarms from PRTG as push messages

[PRTG Network Monitor](https://www.paessler.com/prtg) can start a program when a sensor changes its state
(notification *Execute Program*). With `mrsend.exe` as this program, a PRTG alarm becomes a message of the Message
Router: a pop-up on the PCs of the recipients and – for users who forward their messages to
[Pushover](../README.md#forwarding-to-pushover) – a push message on their phone.

```
 PRTG sensor        trigger + notification template        Message Router server      pop-up on the PC (MessageRouter.exe)
 "Down"      ──►    Execute Program: mrsend.exe prtg  ──►  @it -> users         ──►   push on the phone (Pushover)
                    (on the PRTG core server)    UDP 47800
```

This is the way *from* PRTG. The other direction – PRTG watches the Message Router server – is described in
[Monitoring with PRTG](../README.md#monitoring-with-prtg). Both can be used together.

**Contents:** [Requirements](#requirements) · [1. Install mrsend](#1-install-mrsend-on-the-prtg-server) ·
[2. Notification template](#2-create-the-notification-template) · [3. Test and approve](#3-test-and-approve) ·
[4. Triggers](#4-add-the-triggers) · [5. Phone](#5-push-on-the-phone) · [What the message looks like](#what-the-message-looks-like) ·
[Options](#options-of-mrsend-prtg) · [Several teams, night duty](#examples) · [Troubleshooting](#troubleshooting)

## Requirements

- **PRTG Network Monitor** installed on your own Windows server (64 bit). *PRTG Hosted Monitor* has no *Execute Program*
  notification.
- **`mrsend.exe` 1.6.3** or newer (1.6.2 does not show that an alarm has ended). The Message Router server may be older; the push on the phone needs
  server 1.6.0.
- The PRTG core server reaches the Message Router server on **UDP 47800**, and its clock is right (within 10 minutes).
- A [group](../README.md#groups) for the recipients, e.g. `@it`, or their user names (UPN).
- Administrator rights on the PRTG core server and a PRTG administrator.

## 1. Install mrsend on the PRTG server

PRTG only offers programs from one folder of its program directory on the **core server** (not on a remote probe):

```
C:\Program Files (x86)\PRTG Network Monitor\Notifications\EXE
```

In a PowerShell window **as administrator**, in the folder with the unpacked release:

```powershell
Copy-Item .\mrsend.exe "C:\Program Files (x86)\PRTG Network Monitor\Notifications\EXE"
```
```powershell
& "C:\Program Files (x86)\PRTG Network Monitor\Notifications\EXE\mrsend.exe" configure --server messagerouter.example.domain --name prtg
```

`configure` writes `mrsend.json` next to the EXE. `--name` is the name under which the sender appears in the web admin.

- **Recommended:** also store the fingerprint of the server key, so that nobody can pose as the server on the first
  contact: `configure --fingerprint "AB12 CD34 …"`. `MessageRouterServer.exe fingerprint` on the server shows it.
- **PRTG cluster:** do this on **every** node; each node is a sender of its own and is approved once.
- **Update:** replace `mrsend.exe` in the same folder. `mrsend.json` and the approval stay.

## 2. Create the notification template

In the PRTG web interface *Setup → Account Settings → Notification Templates*, add a template, e.g. **Message Router**,
and switch on **Execute Program**:

| Field | Value |
|---|---|
| Executable File | `mrsend.exe` |
| Parameters | the line below |
| Domain or Computer Name, User Name, Password | leave empty: the program runs under the account of the PRTG core server service (normally *Local System*) |
| Timeout (Sec.) | `60` |

**Parameters** – one line; only `@it` has to be changed:

```
prtg --to "@it" --status "%status" --device "%device" --host "%host" --sensor "%shortname" --group "%group" --value "%lastvalue" --down "%down" --since "%since" --link "%linksensor" --message "%message"
```

PRTG replaces the words with `%` by the values of the sensor. Two rules:

- **`--message` must be the last option.** Everything after it belongs to the message, whatever it contains.
- Options can be left out, but not misspelled: an unknown option is an error (exit code 1, see the log).

> **Why `prtg` and not `mrsend send --text "%message"`?** Sensor messages can contain quotes and backslashes
> (`Disk "C:\"`). In a normal command line they break the parameters apart, and the alarm is lost or cut off. `mrsend prtg`
> reads the command line itself and takes every value literally. It also derives title and severity from the status.

PRTG does not summarize *Execute Program* notifications: every alarm is a message of its own.

## 3. Test and approve

A new sender must be approved once.

1. In *Notification Templates*, select the template and choose **Send test notification**. This first call only
   registers the sender (exit code 3), no message is sent yet.
2. In the web admin of the Message Router under **Approvals**, approve the sender `prtg`, or on the server
   `MessageRouterServer.exe approve <ID>`. The ID is also in the [log](#troubleshooting).
3. **Send test notification** again. The recipients get *PRTG test notification*.

PRTG does not fill in the placeholders in a test but passes on `%device` and so on. `mrsend` recognizes this and sends the
short test text instead. To see a real alarm, use *Simulate Error Status* in the context menu of a sensor that has the trigger
from step 4, and *Resume* it afterwards.

The approval belongs to the Windows account that runs `mrsend`. A test in your own PowerShell window is therefore
**another sender** and does not prove that the call from PRTG works. If you ever enter a user name in the template, approve
once more.

## 4. Add the triggers

A trigger says when the template is used. Triggers are inherited: set on the *Root* group they apply to all sensors,
set on a group, device or sensor only there. On the tab **Notification Triggers**, *Add State Trigger*:

| Trigger | Setting |
|---|---|
| Failure | When sensor status is **Down** for at least **60** seconds, perform **Message Router** |
| Reminder (optional) | When sensor status is **Down** for at least **900** seconds, perform **Message Router** and repeat every **60** minutes |
| Recovery | When sensor status is no longer **Down**, perform **Message Router**. The message says *Down ended (now: Up)* |
| Warnings (optional) | a second state trigger for **Warning**, for example with a delay of 600 seconds |

The first three rows are one state trigger. One template is enough for all of them, because the message follows the
status. Do not choose a delay shorter than the scanning interval of the sensors, and do not repeat too often: every
repetition is a new pop-up and a new push.

## 5. Push on the phone

No setting in PRTG is needed for this:

1. The administrator switches Pushover on: web admin *Settings → Pushover* ([description](../README.md#forwarding-to-pushover)).
2. Each user stores their key in the client (tray menu *Add Pushover key …*) and ticks *Forward to Pushover*.
3. *From severity* in the same window decides which alarms reach the phone:

| Status in PRTG | Severity | On the phone with *From severity* … | How Pushover notifies |
|---|---|---|---|
| Down, Down (Partial) | HIGH | LOW, MEDIUM, HIGH | normal, silent during the quiet hours of the phone |
| Warning, Unusual | MEDIUM | LOW, MEDIUM | normal |
| Up, Paused, Down (Acknowledged) | LOW | LOW | without a sound |
| any, with `--severity CRITICAL` (all-clear: `--severity-ended`) | CRITICAL | always | with high priority, also during the quiet hours |

With *HIGH and higher* a user gets failures but **no recovery** on the phone, because *Up* is LOW. Who wants both needs
*LOW – all messages*, or the option `--severity-ended HIGH` in the parameters.

If alarms should wake somebody at night, use a template with `--severity CRITICAL` ([example](#examples)). On the PC
CRITICAL also plays the alarm sound and is shown even during *Silence for …*.

## What the message looks like

| | |
|---|---|
| Title | `DOWN: SRV-FILE01 - Disk C:` |
| From | `PRTG` (change with `--from`) |
| Text | **Down** for 5 m 20 s (in red)<br>Device: SRV-FILE01 (10.0.0.5)<br>Sensor: Disk C:<br>Group: Servers<br>Value: 3 %<br>Since: 23.12.2026 08:00<br><br>Free space 3 % is below 5 %<br><br>`https://prtg.example.domain/sensor.htm?id=2042` (link) |

| Status | Severity | Color | Pop-up stays |
|---|---|---|---|
| Down, Down (Partial) | HIGH | red | until confirmed |
| Warning, Unusual, everything unknown | MEDIUM | orange | until confirmed |
| Down (Acknowledged) | LOW | orange | until confirmed |
| Up | LOW | green | 5 minutes |
| Paused | LOW | gray | 5 minutes |

When a problem ends, title and first line say so, together with the status now:

| `%status` | Title | Severity |
|---|---|---|
| Down ended (now: Up) | `DOWN ENDED (now: Up): SRV-FILE01 - Disk C:` | LOW |
| Down ended (now: Warning) | `DOWN ENDED (now: Warning): SRV-FILE01 - Disk C:` | MEDIUM |

English and German status names are recognized. In other languages every status counts as MEDIUM; set `--severity` then.

## Options of `mrsend prtg`

| Option | PRTG placeholder | Meaning |
|---|---|---|
| `--to` | – | **required:** `@group` and/or UPN, several separated by commas |
| `--status` | `%status` | previous and current status; decides on title, severity and color. Do not use `%laststatus`: it is only the current status, so *Down ended (now: Warning)* would look like a new warning |
| `--device`, `--sensor` | `%device`, `%shortname` | in the title and the text (`%name` = sensor name including the type) |
| `--host` | `%host` | address of the device, in parentheses |
| `--group` | `%group` | group in PRTG |
| `--value` | `%lastvalue` | last value |
| `--down` | `%down` | how long it has been down; shown only for *Down* |
| `--since` | `%since` | since when the status exists |
| `--link` | `%linksensor` | link to the sensor |
| `--message` | `%message` | message of the sensor, **last option**; longer than 3000 characters is cut |
| `--severity` | – | `LOW`, `MEDIUM`, `HIGH` or `CRITICAL` instead of the severity from the status |
| `--severity-ended` | – | severity of the all-clear (*Down ended …*, *Up*); without it `--severity` applies to the all-clear, too |
| `--timeout` | – | display time in seconds, `0` = until confirmed, instead of the one from the status |
| `--from` | – | sender shown in the message, default `PRTG` |
| `--log` | – | other log file |
| `--server`, `--port`, `--fingerprint`, `--name`, `--data` | – | as for [`mrsend send`](../README.md#sending-messages); normally in `mrsend.json` |

Empty values are left out of the text.

**Exit codes:** 0 sent · 1 wrong parameters · 2 error or server not reachable · 3 sender not approved. PRTG treats
everything but 0 as failed and tries again, up to three times in all. 0 means that the server accepted the message, not that somebody
has read it – the web admin page *Messages* shows that. Users who are offline get the message when they log on.

## Examples

**Several teams** – one template per team, e.g. *Message Router Network* with `--to "@network"`, used by triggers on the
group of that team. Several recipients in one template: `--to "@network,anna@example.domain"`.

**Night duty** – a template *Message Router CRITICAL* for the most important systems:

```
prtg --to "@oncall" --severity CRITICAL --severity-ended LOW --status "%status" --device "%device" --host "%host" --sensor "%shortname" --value "%lastvalue" --down "%down" --link "%linksensor" --message "%message"
```

`--severity-ended LOW` keeps the all-clear from arriving as CRITICAL with the alarm sound. A *schedule* in the template can limit it to the night.

**Escalation** – perform *Message Router* at once and *Message Router CRITICAL* after 15 minutes, in the same state trigger.

**Short message** without details:

```
prtg --to "@it" --status "%status" --device "%device" --sensor "%shortname" --message "%message"
```

## Troubleshooting

`mrsend prtg` always writes a log, because PRTG does not show the output of the program. When it runs as *Local System*:

```
C:\Windows\System32\config\systemprofile\AppData\Local\MessageRouter\sender\mrsend.log
```

For another account it is `%LOCALAPPDATA%\MessageRouter\sender\mrsend.log` of that account. The first folder can only be
opened as administrator; a more convenient place is for example `--log "C:\ProgramData\Paessler\mrsend.log"` in the parameters.

```
2026-12-23 08:39:51 INFO  PRTG alarm to @it: DOWN: SRV-FILE01 - Disk C:
2026-12-23 08:39:51 INFO  Message 7c19a32296d0de54 sent to 2 user(s) (2 client(s) online).
```

| Symptom | Cause |
|---|---|
| `mrsend.exe` is not in the list *Executable File* | wrong folder, or copied to a remote probe instead of the core server; reload the page |
| no log file at all | PRTG did not start the program: trigger missing, paused or not inherited, template paused or outside its schedule. Try *Send test notification* |
| log: *is waiting for approval* | step 3: approve the ID from the log. Appears again after a change of the account in the template |
| log: *Server … is not responding* | server name in `mrsend.json`, DNS on the PRTG server, UDP 47800 in the firewalls, Message Router service not running, clocks differ by more than 10 minutes |
| log: *server key* does not match | the server was set up anew: `configure --server …` again as the same account, or delete `server.pin` in the folder of the log; adjust a stored fingerprint |
| log: *Unknown group(s)* | group misspelled in `--to`, or deleted in the web admin |
| log: *unknown option* | option misspelled in the parameters |
| log: *--to missing* | `--to` is missing or stands after `--message` |
| pop-up arrives, phone stays silent | Pushover off, no key, *From severity* higher than the severity of the alarm (table in [step 5](#5-push-on-the-phone)), or quiet hours of the phone. The details of a message in the web admin show the Pushover state per user |
| the end of an alarm looks like a new alarm | `--status "%laststatus"` in the parameters: change it to `%status`, and `mrsend.exe` must be 1.6.3 or newer |
| the all-clear arrives as CRITICAL | `--severity CRITICAL` without `--severity-ended LOW` |
| every alarm is MEDIUM | `--status` is missing, or PRTG uses a language other than English or German |
| too many messages | longer delay in the trigger, no repetition, dependencies in PRTG (a failed router pauses the devices behind it) |

**Test by hand** (runs under your account, so it needs its own approval):

```powershell
& "C:\Program Files (x86)\PRTG Network Monitor\Notifications\EXE\mrsend.exe" prtg --to "@it" --status "Down" --device "SRV-TEST" --sensor "Ping" --message "Test by hand"
```

PRTG documentation: [notification templates](https://www.paessler.com/manuals/prtg/notification_templates) ·
[custom notifications](https://www.paessler.com/manuals/prtg/custom_notifications) ·
[triggers](https://www.paessler.com/manuals/prtg/notification_triggers_settings) ·
[placeholders](https://www.paessler.com/manuals/prtg/list_of_placeholders_for_notifications)
