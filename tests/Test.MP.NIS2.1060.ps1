function Test-MtNis2BackupCoverage {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for points 4.2.1 and 4.2.2(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    When Nis2.BackupScopes includes AzureVirtualMachines, Azure Resource Graph supplies virtual machines and
    their Recovery Services backup items. A machine passes with an active Protected item whose last backup is
    Completed, CompletedWithWarnings or Healthy, without reported disk selection. A nonempty exclusion list or
    any inclusion list leaves coverage to check. A stopped, paused or suspended item never overrides an active
    one. No item, stopped protection alone, a protection error or a failed backup fails the test. Pending setup,
    unknown states and selective backups require investigation if no failure is found. The table shows
    lastBackupTime for up to 50 active items without judging age. Other backup tools, Backup vaults and Microsoft
    365 data are outside this check. The result covers only the Azure resources this connection can read.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1060',
        Title = 'Every Azure virtual machine is protected by Azure Backup, when the entity backs them up with it (4.2.1, 4.2.2(b))',
        Product = 'azure',
        Feature = 'backup',
        Area = 'data-protection',
        ResourceType = 'AzureResource',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1485', 'T1490'),
        Control = ('eu-2024-2690:4.2.1', 'eu-2024-2690:4.2.2(b)'),
        Service = 'Azure',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Scopes that the entity's backup plan protects with Azure Backup: AzureVirtualMachines.
        [MaesterParameter(Setting = 'Nis2.BackupScopes')]
        [ValidateSet('AzureVirtualMachines')]
        [string[]] $BackupScopes
    )

    if (-not $PSBoundParameters.ContainsKey('BackupScopes') -or @($BackupScopes).Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.BackupScopes is not set. Declare the scopes that your backup plan protects with Azure Backup, AzureVirtualMachines, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.BackupScopes": [ "AzureVirtualMachines" ] } }`. Many entities back up with another tool, so the pack has no default.'
        return $null
    }

    $lead = "A pass supports points 4.2.1 and 4.2.2(b) for the VMs in Nis2.BackupScopes. Each has a protected item with a completed backup and no reported disk exclusion. No age threshold is declared. The result covers only the Azure resources this connection can read."

    # Azure virtual machines and their Azure Backup items, through Azure Resource Graph.
    try {
        $vms = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | where type =~ 'microsoft.compute/virtualmachines' | project id = tolower(id) | order by id asc")
        $items = @(Invoke-MtAzureResourceGraphRequest -Query "RecoveryServicesResources | where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems' | where tostring(properties.backupManagementType) == 'AzureIaasVM' | project id, vm = tolower(tostring(properties.sourceResourceId)), state = tostring(properties.protectionState), lastStatus = tostring(properties.lastBackupStatus), lastTime = tostring(properties.lastBackupTime), disks = properties.extendedProperties.diskExclusionProperties | order by id asc")
    } catch {
        $code = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($code -notin 401, 403) { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_; return $null }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph denied access ($code). Check the Reader role on the subscriptions."
        return $null
    }
    if ($vms.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'This Azure connection reads no virtual machine.'
        return $null
    }

    # An inclusion list can leave data disks out, even when it is empty.
    $stoppedStates = 'ProtectionStopped', 'ProtectionPaused', 'BackupsSuspended'
    $counts = [ordered]@{ ok = 0; missing = 0; stopped = 0; error = 0; failed = 0; setting = 0; unknown = 0; selective = 0 }
    $dates = [System.Collections.Generic.List[object]]::new()
    foreach ($vm in $vms) {
        $mine = @($items | Where-Object { $_.vm -eq $vm.id })
        $active = @($mine | Where-Object { $_.state -notin $stoppedStates })
        $completed = @($active | Where-Object { $_.state -eq 'Protected' -and $_.lastStatus -in 'Completed', 'CompletedWithWarnings', 'Healthy' })
        $full = @($completed | Where-Object { -not $_.disks -or ($_.disks.isInclusionList -eq $false -and @($_.disks.diskLunList | Where-Object { $null -ne $_ }).Count -eq 0) })
        if ($full.Count) { $counts.ok++ }
        elseif ($completed.Count) { $counts.selective++ }
        elseif (@($active | Where-Object { $_.state -eq 'ProtectionError' }).Count) { $counts.error++ }
        elseif (@($active | Where-Object { $_.lastStatus -in 'Failed', 'Unhealthy' }).Count) { $counts.failed++ }
        elseif (@($active | Where-Object { $_.state -eq 'IRPending' -or ($_.state -eq 'Protected' -and $_.lastStatus -in '', 'IRPending', 'InProgress') }).Count) { $counts.setting++ }
        elseif ($active.Count) { $counts.unknown++ }
        elseif ($mine.Count) { $counts.stopped++ }
        else { $counts.missing++ }
        foreach ($item in $active) {
            $dates.Add([pscustomobject]@{ Vm = ([string]$vm.id -split '/')[-1]; Date = [string]$item.lastTime })
        }
    }
    $table = "| Virtual machines | Protected | No backup item | Stopped | Protection error | Last backup failed | Being set up | Unknown state | Check disks |`n| --- | --- | --- | --- | --- | --- | --- | --- | --- |`n| $($vms.Count) | $($counts.ok) | $($counts.missing) | $($counts.stopped) | $($counts.error) | $($counts.failed) | $($counts.setting) | $($counts.unknown) | $($counts.selective) |`n"
    if ($dates.Count) {
        $table += "`n| VM | Last backup per active item (up to 50, age not assessed) |`n| --- | --- |`n"
        foreach ($row in @($dates | Sort-Object Date, Vm | Select-Object -First 50)) {
            $when = if ($row.Date) { Get-MtSafeMarkdown -Text $row.Date } else { '-' }
            $table += "| $(Get-MtSafeMarkdown -Text $row.Vm) | $when |`n"
        }
    }
    if ($counts.missing + $counts.stopped + $counts.error + $counts.failed -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one virtual machine has no healthy active backup item. Its backup item is missing, protection has stopped, a protection error occurred, or the last backup failed.`n`n$table"
        return $false
    }
    if ($counts.setting + $counts.unknown + $counts.selective -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nCheck the machines still being set up, with an unknown state or with a disk selection.`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nEvery virtual machine is protected by Azure Backup.`n`n$table"
    return $true
}
