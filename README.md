# HTB Splunk SPL Cheatsheet

> SPL searches from Hack The Box Academy - Splunk modules.

## Authentication & Logon

### Kerberos TGT Requests (EventCode 4768)
```spl
index=* sourcetype="WinEventLog:Security" EventCode=4768
| stats count by Account_Name
| sort -count
```

### Distinct Computers per Account (EventCode 4624)
```spl
index=* sourcetype="WinEventLog:Security" EventCode=4624 Account_Name=SYSTEM
| stats dc(ComputerName) as distinct_computers
```

### Login Activity Within 10 Minutes (EventCode 4624)
```spl
index=* sourcetype="WinEventLog:Security" EventCode=4624
| stats min(_time) as first_login max(_time) as last_login count as attempts by Account_Name
| eval duration_minutes = (last_login - first_login) / 60
| where duration_minutes < 10
| sort -attempts
```

## Process Execution (EventCode 1)

### net view
```spl
index=* EventCode=1 CommandLine="*net view*"
| table _time, ComputerName, User, CommandLine
```

### rundll32 with Parent Process
```spl
index=* EventCode=1 Image="*rundll32.exe*"
| table _time, Image, ParentImage, CommandLine, User
```

### PsExec
```spl
index=* EventCode=1 Image="*PsExec*" OR CommandLine="*psexec*"
| table _time, CommandLine, User, ParentImage
```

### Initial Infection - Suspicious Processes
```spl
index=* EventCode=1 (Image="*demon.exe*" OR Image="*randomfile.exe*" OR Image="*SharpHound*")
| table _time, Image, ParentImage, CommandLine, User
| sort _time
```

### All Processes Sorted by Time
```spl
index=* EventCode=1
| table _time, Image, ParentImage, CommandLine, User
| sort _time
```

## DLL Loads (EventCode 7)

### clr.dll per Process
```spl
index=* EventCode=7 ImageLoaded="*clr.dll*"
| stats count by Image
| sort -count
```

### Suspicious clr.dll Loads (Exclude Legitimate)
```spl
index=* EventCode=7 ImageLoaded="*clr.dll*"
| search NOT Image="*powershell*" NOT Image="*taskhostw*" NOT Image="*msiexec*"
  NOT Image="*sdiaghost*" NOT Image="*mmc*" NOT Image="*Corsair*"
  NOT Image="*VisualStudio*" NOT Image="*Teams*"
| stats count by Image
| sort -count
```

## Process Injection (EventCode 8)

### Thread Injection Outliers - Standard Deviation
```spl
index=* EventCode=8
| stats count by SourceImage
| eventstats avg(count) as avg stdev(count) as stdev
| eval threshold = avg + (2 * stdev)
| where count > threshold
| table SourceImage, count, avg, stdev, threshold
| sort -count
```

### Remote Thread in Specific Process
```spl
index=* EventCode=8 TargetImage="*rundll32.exe*"
| table _time, SourceImage, TargetImage, User
```

## LSASS Dumping (EventCode 10)

### Processes Accessing lsass
```spl
index=* EventCode=10 TargetImage="*lsass.exe*"
| table _time, SourceImage, SourceUser, GrantedAccess
```

## Process Termination (EventCode 5)

### Temporary Processes
```spl
index=* EventCode=5 Image="*notepad.exe*" OR Image="*rundll32.exe*" OR Image="*randomfile.exe*"
| table _time, Image, User
```

## Network Connections (EventCode 3)

### All Destinations per Process
```spl
index=* EventCode=3
| stats count by DestinationIp, Image
| sort -count
```

### Internal Network Connections
```spl
index=* EventCode=3 DestinationIp="10.0.0.*"
| stats count by DestinationIp, Image
| sort -count
```

### SharpHound
```spl
index=* EventCode=3 Image="*SharpHound.exe*"
| stats count
```

### C2 Outbound
```spl
index=* EventCode=3 (Image="*demon.exe*" OR Image="*randomfile.exe*")
| stats count by DestinationIp
| sort -count
```

### C2 Inbound
```spl
index=* EventCode=3 (SourceIp="10.0.0.186" OR SourceIp="10.0.0.91")
| stats count by SourceIp, DestinationIp, DestinationPort
| sort -count
```

## General

### Sourcetypes Overview
```spl
index=* | stats count by sourcetype | sort -count
```

### EventCodes in Security Logs
```spl
index=* sourcetype="WinEventLog:Security"
| stats count by EventCode
| sort -count
```
