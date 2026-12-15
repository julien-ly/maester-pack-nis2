function Test-MtNis2BackupCoverage {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for points 4.2.1 and 4.2.2(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Points 4.2.1 and 4.2.2(b) ask the relevant entities to maintain backup copies of data (4.2.1) and lay down
    backup plans which include assurance that backup copies are complete and accurate, including configuration data
    and data stored in cloud computing service environment (4.2.2(b)). The entity declares in Nis2.BackupScopes the
    scopes that it protects with Azure Backup; when another tool backs up its virtual machines, it does not declare
    them, and the test is skipped. For Azure virtual machines, the test lists the machines and the Azure Backup
    items of Recovery Services vaults through Azure Resource Graph, and judges each machine: protected when one of
    its items is Protected with a completed last backup; otherwise not protected when one of its items failed
    (Failed or Unhealthy); otherwise being set up when an item is IRPending or has no completed backup yet;
    otherwise missing. After a successful backup, the status read is Completed or CompletedWithWarnings, not Healthy
    as Microsoft documents it for lastBackupStatus: the test accepts all three. The verdict: a machine missing or
    with a failed backup fails the test; otherwise a machine being set up asks for investigation; otherwise it
    passes. When Azure Resource Graph cannot be read, the test is skipped and says so; with no virtual machine, it
    is skipped too. The Microsoft 365 part of points 4.2.1 and 4.2.2(b), mailboxes, OneDrive and sites backed up
    with Microsoft 365 Backup, is not tested yet: Microsoft documents its Backup Storage APIs for registered backup
    applications (https://learn.microsoft.com/graph/backup-storage-error-codes), and in the lab Microsoft Graph
    refused the protection units with a 403, delegated and app-only, with the service active. Every Azure virtual
    machine that Azure Resource Graph returns is protected by Azure Backup, with a completed last backup. Whether
    backups can be restored, and configuration data, are not read; the data of Microsoft 365 is not tested yet.
    Point 4.2.2(b) asks for assurance that backup copies are complete. The test reads that each Azure virtual
    machine is under protection with a completed backup: reading that coverage as completeness is ours, and it says
    nothing of their accuracy.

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

    $lead = "A pass supports points 4.2.1 and 4.2.2(b) for Azure virtual machines, when Nis2.BackupScopes declares them: every machine is protected by Azure Backup, with a completed last backup. Subscriptions that this Azure connection cannot read, Backup vaults of Azure Backup, backups made with other tools, and the data of Microsoft 365 are not read."

    # Azure virtual machines and their Azure Backup items, through Azure Resource Graph.
    try {
        $vms = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | where type =~ 'microsoft.compute/virtualmachines' | project id = tolower(id)")
        $items = @(Invoke-MtAzureResourceGraphRequest -Query "RecoveryServicesResources | where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems' | where tostring(properties.backupManagementType) == 'AzureIaasVM' | project vm = tolower(tostring(properties.sourceResourceId)), state = tostring(properties.protectionState), lastStatus = tostring(properties.lastBackupStatus)")
    } catch {
        $why = ([string]$_.Exception.Message -split "`n")[0]; if ($why.Length -gt 300) { $why = $why.Substring(0, 300) + '...' }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph could not be read: Maester is not connected to Azure, or the query was refused; the connection needs Reader on the subscriptions. The error: $why"
        return $null
    }
    if ($vms.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'This Azure connection reads no virtual machine.'
        return $null
    }

    # Each machine: protected when one item is Protected with a completed last backup (the lab showed Completed, Microsoft documents Healthy);
    # otherwise not protected when an item failed; otherwise being set up when an item is IRPending or has no completed backup yet; otherwise missing.
    $counts = @{ ok = 0; failed = 0; setting = 0; missing = 0 }
    foreach ($vm in $vms) {
        $mine = @($items | Where-Object { $_.vm -eq $vm.id })
        if (@($mine | Where-Object { $_.state -eq 'Protected' -and $_.lastStatus -in 'Completed', 'CompletedWithWarnings', 'Healthy' }).Count) { $counts.ok++ }
        elseif (@($mine | Where-Object { $_.lastStatus -in 'Failed', 'Unhealthy' }).Count) { $counts.failed++ }
        elseif (@($mine | Where-Object { $_.state -eq 'IRPending' -or ($_.state -eq 'Protected' -and $_.lastStatus -in '', 'IRPending', 'InProgress') }).Count) { $counts.setting++ }
        else { $counts.missing++ }
    }
    $table = "| Virtual machines | Protected | Not protected | Last backup failed | Being set up |`n| --- | --- | --- | --- | --- |`n| $($vms.Count) | $($counts.ok) | $($counts.missing) | $($counts.failed) | $($counts.setting) |`n"
    if ($counts.missing + $counts.failed -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one virtual machine is not protected by Azure Backup.`n`n$table"
        return $false
    }
    if ($counts.setting -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nAt least one virtual machine has no completed backup yet.`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nEvery virtual machine is protected by Azure Backup.`n`n$table"
    return $true
}
