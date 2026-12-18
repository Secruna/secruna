# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
$ErrorActionPreference = 'Stop'
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$xml = (Get-Content -Raw -LiteralPath "$PSScriptRoot/managed-login.xml").Replace('{{user_sid}}', $sid)
# A string reaches Task Scheduler as UTF-16, so the file's UTF-8 declaration is refused ("unable to switch the
# encoding"); validate the document without its declaration. The template itself stays UTF-8 for schtasks /XML.
$xml = $xml -replace '^\s*<\?xml[^>]*\?>\s*', ''
$scheduler = New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
# TASK_VALIDATE_ONLY = 1; TASK_LOGON_INTERACTIVE_TOKEN = 3. No task is registered or run.
$null = $scheduler.GetFolder('\').RegisterTask('Secruna managed login validation', $xml, 1, $null, $null, 3, $null)
Write-Output 'Task Scheduler XML: validated without registration'
