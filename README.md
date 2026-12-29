# Detection Testing Guide

## Overview

This guide explains how to validate the detection rule for **Allow Inbound Traffic in Firewall Rule**.

The test verifies that:

- A PowerShell command creating an inbound firewall rule with `Action Allow` triggers the detection.
- A similar command using `Action Block` does not trigger the detection.
- The generated PowerShell Script Block Logging events are successfully forwarded to Splunk.
- The detection search and its filtering macros work as expected.

## 1. Prerequisites and Preparation

Before running the tests, make sure you have:

- A Windows test machine.
- PowerShell administrator privileges.
- Splunk Universal Forwarder installed and running.
- PowerShell Operational event logs forwarded to Splunk.
- The required Splunk macros configured.

### Enable PowerShell Script Block Logging

Run the following command in an elevated PowerShell session:

```powershell
$p = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $p -Force | Out-Null
Set-ItemProperty -Path $p -Name EnableScriptBlockLogging -Value 1
```

Alternatively, enable it through Group Policy:

Administrative Templates > Windows Components > Windows PowerShell > Turn on PowerShell Script Block Logging.

### Configure Universal Forwarder

Add the following configuration to `inputs.conf`:

```ini
[WinEventLog://Microsoft-Windows-PowerShell/Operational]
disabled = 0
renderXml = true
index = <your_windows_index>
```

XML rendering and the Splunk Add-on for Microsoft Windows provide fields required by the detection, including `ScriptBlockText`.

### Verify Required Macros

In Splunk, navigate to:

Settings > Advanced Search > Search Macros

Make sure these macros are available:

- `powershell`
- `security_content_ctime`
- `allow_inbound_traffic_in_firewall_rule_filter`

The `powershell` macro must match the source of your PowerShell event channel.

## 2. Execute the Tests

**Important:**

- Run each test command separately.
- Do not combine positive and negative test commands into one script block.
- Do not add comments containing the detection keywords to the test commands.
- Run the tests only in an isolated test environment.

### Test 1: Positive Test

Expected result: **The detection should trigger.**

Run:

```powershell
New-NetFirewallRule -DisplayName "ESCU-TEST-4444" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 4444 -Profile Any
```

This command creates an inbound firewall rule allowing TCP traffic on port 4444.

### Test 2: Negative Test

Expected result: **The detection should not trigger.**

Run this command separately:

```powershell
New-NetFirewallRule -DisplayName "ESCU-TEST-NEG" -Direction Inbound -Action Block -Protocol TCP -LocalPort 4445
```

This command creates a blocking firewall rule instead of an allowing rule.

### Cleanup

After testing, remove the temporary firewall rules:

```powershell
Remove-NetFirewallRule -DisplayName "ESCU-TEST-4444"
Remove-NetFirewallRule -DisplayName "ESCU-TEST-NEG"
```

### Optional: Detection Gap Test

Run:

```powershell
netsh advfirewall firewall add rule name=x dir=in action=allow protocol=TCP localport=4444
```

Expected result: This command will not trigger the current detection because the detection specifically requires `-LocalPort`.

This represents a known detection gap that may require a separate detection rule.

## 3. Verify the Results

### A. Verify Events on Windows

Run:

```powershell
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 50 |
  Where-Object { $_.Id -eq 4104 -and $_.Message -like "*ESCU-TEST*" } |
  Format-List TimeCreated, Message
```

Expected result:

You should see PowerShell Event ID 4104 containing the test command.

### B. Verify Events in Splunk

Wait a few minutes for Universal Forwarder to forward the events.

Run:

```spl
index=<your_index> host=<test_host> EventCode=4104 "ESCU-TEST" earliest=-30m
| table _time host EventCode ScriptBlockText
```

Expected result:

You should see the positive and negative test events in Splunk.

### C. Run the Detection Search

Replace the host and index placeholders as needed.

```spl
`powershell` host=<test_host> EventCode=4104 ScriptBlockText="*firewall*" ScriptBlockText="*Inbound*" ScriptBlockText="*Allow*" ScriptBlockText="*-LocalPort*" earliest=-30m
| fillnull
| stats count min(_time) as firstTime max(_time) as lastTime BY dest signature signature_id user_id vendor_product EventID Guid Opcode Name Path ProcessID ScriptBlockId ScriptBlockText
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| `allow_inbound_traffic_in_firewall_rule_filter`
```

Expected result:

- The positive test should match the detection.
- The negative test should not match because it uses `Action Block`.
- The optional `netsh` test should not match this detection.

### D. Verify the Correlation Search in Enterprise Security

1. Open Content Management.
2. Locate the detection rule.
3. Select **Run search**.
4. Review the search results.
5. For a notable event, allow the scheduled correlation search to run or configure a short test schedule, such as every five minutes.
6. Open Incident Review and check for the resulting notable event.

## 4. Troubleshooting

| Problem | Possible cause |
|---|---|
| No Event ID 4104 on Windows | Script Block Logging is not enabled. |
| Event exists on Windows but not in Splunk | Incorrect `inputs.conf`, index configuration, or Universal Forwarder issue. |
| Events exist but detection returns no results | Incorrect PowerShell macro or missing `ScriptBlockText` extraction. |
| Macro error | Required ESCU macros are missing or not configured. |
| Only some test commands appear | Script blocks may be split across multiple events. Check `MessageNumber` and `MessageTotal`. |

For field extraction troubleshooting, try:

```spl
index=<your_index> EventCode=4104
| fieldsummary
```

## 5. Optional: Automated Testing

For larger-scale testing, consider:

- [Splunk Attack Data](https://github.com/splunk/attack_data)
- [Splunk Attack Range](https://github.com/splunk/attack_range)

For a quick validation, the manual tests described above should be sufficient.

## 6. Expected Test Results

| Test | Expected Detection Result |
|---|---|
| Positive: Inbound + Allow | Alert |
| Negative: Inbound + Block | No alert |
| Optional: Netsh command | No alert |

**Success Criteria:** The detection successfully identifies the positive PowerShell test while excluding the negative test.
