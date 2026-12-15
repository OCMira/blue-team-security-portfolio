param(
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [int]$HoursBack = 24
)

# Read-only Windows Security log export. Run in an elevated PowerShell window.
# Command-line details for event 4688 require the Windows audit setting that records them.
$ErrorActionPreference = 'Stop'
$eventIds = @(4624, 4625, 4688, 4728, 4732, 1102)
$records = Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = $eventIds
    StartTime = (Get-Date).AddHours(-$HoursBack)
}
$target = [System.IO.Path]::GetFullPath($OutputPath)
$folder = [System.IO.Path]::GetDirectoryName($target)
[System.IO.Directory]::CreateDirectory($folder) | Out-Null
$writer = [System.IO.StreamWriter]::new($target, $false, [System.Text.UTF8Encoding]::new($false))
try {
    foreach ($record in ($records | Sort-Object TimeCreated, RecordId)) {
        [xml]$xml = $record.ToXml()
        $data = @{}
        foreach ($node in $xml.Event.EventData.Data) {
            if ($node.Name) { $data[$node.Name] = [string]$node.'#text' }
        }
        $kind = switch ($record.Id) {
            4624 { 'auth_success' }
            4625 { 'auth_failure' }
            4688 { 'process_start' }
            4728 { 'group_membership_added' }
            4732 { 'group_membership_added' }
            1102 { 'event_log_cleared' }
        }
        $event = [ordered]@{
            id = "win-$($record.MachineName)-$($record.RecordId)"
            timestamp = $record.TimeCreated.ToUniversalTime().ToString('o')
            source = 'windows_security'
            host = [string]$record.MachineName
            event_type = $kind
        }
        if ($record.Id -in @(4624, 4625)) {
            $event.user = [string]$data.TargetUserName
            $event.src_ip = [string]$data.IpAddress
        } elseif ($record.Id -eq 4688) {
            $event.user = [string]$data.SubjectUserName
            $event.process = [string]$data.NewProcessName
            $event.command_line = [string]$data.CommandLine
        } elseif ($record.Id -in @(4728, 4732)) {
            $event.user = [string]$data.MemberName
            $event.actor = [string]$data.SubjectUserName
            $event.target_group = [string]$data.TargetUserName
        } elseif ($record.Id -eq 1102) {
            $event.user = [string]$data.SubjectUserName
            $event.log_name = 'Security'
        }
        $writer.WriteLine(($event | ConvertTo-Json -Compress -Depth 5))
    }
} finally {
    $writer.Dispose()
}
Write-Output "Exported $($records.Count) events to $target"
