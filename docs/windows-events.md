# Feeding Windows Event Logs into SOC-EMPLOYEE-SM

The monitor reads a Windows security log that has been exported to a file on the server it runs on, one JSON object per line. Nothing else is needed on the Windows side: no agent, no port, no credential. You choose how the file gets there, and the monitor reads it the same way it reads nginx or auth logs.

## What it reads

| Event ID | Meaning | Severity | ATT&CK |
| --- | --- | --- | --- |
| 4624 | successful logon | medium | T1078 Valid Accounts |
| 4625 | failed logon | high | T1110.001 Password Guessing |
| 4720 | user account created | high | T1136 Create Account |
| 4726 | user account deleted | medium | T1098 Account Manipulation |
| 4732 | member added to a security group | high | T1098 Account Manipulation |
| 7045 | service installed | high | T1543.003 Windows Service |

Anything else in the file is ignored, so you can export a wider range without noise.

## The line format

One JSON object per line, with the event id, an optional timestamp and the fields you care about:

```json
{"EventID": 4625, "TimeCreated": "2026-12-31T02:00:00Z", "Computer": "DC01", "Data": {"TargetUserName": "administrator", "IpAddress": "198.51.100.77"}}
{"EventID": 7045, "Computer": "DC01", "Data": {"ServiceName": "RemoteTool", "TargetUserName": "SYSTEM"}}
```

`EventID` and `Data` are required; `TimeCreated`, `Computer` and the individual fields are optional and only make the incident richer.

## Producing the file on Windows

Run this in PowerShell as an administrator. It exports the last day of the six event ids above, one JSON line each, and appends them to a file:

```powershell
$ids = 4624, 4625, 4720, 4726, 4732, 7045
$since = (Get-Date).AddDays(-1)
$events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$ids; StartTime=$since}
$events | ForEach-Object {
  $xml = [xml]$_.ToXml()
  $data = @{}
  $xml.Event.EventData.Data | ForEach-Object { $data[$_.Name] = $_.'#text' }
  [pscustomobject]@{
    EventID     = $_.Id
    TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
    Computer    = $_.MachineName
    Data        = $data
  } | ConvertTo-Json -Compress -Depth 4
} | Add-Content -Path 'C:\ProgramData\soc\security.jsonl'
```

To keep it current, save that as `C:\ProgramData\soc\export.ps1` and run it every five minutes from Task Scheduler. Each run appends, and the monitor remembers its offset, so nothing is read twice.

If you would rather pull the file than push it, copy it to the Linux server with `scp` on the same five-minute schedule; the monitor only cares that the file grows.

## Telling the monitor about it

In the console: Admin, Settings, Log sources, then switch on **Windows Event Log** and set **Windows log file** to the path on the server, for example `/var/log/windows/security.jsonl`. The change applies immediately and is written to the audit log.

In `.env`, the same two settings:

```ini
WINDOWS_EVENTS_ENABLED=true
WINDOWS_EVENTS_PATH=/var/log/windows/security.jsonl
```

The status page then shows the source as live, with the path and how many lines have been read. If the file is not there yet it says so and keeps trying; nothing else is affected.

## What you get

Every Windows event becomes an incident like any other: it groups with repeats from the same source, gets a severity, carries its ATT&CK technique, appears in the ATT&CK view, and raises an alert on Telegram if it clears the bar. The incident page shows the account, the host, the event id and the time, and the PDF case file prints the same facts.

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
