function Test-MtNis2BackupStorageRedundancy {
    <#
    .SYNOPSIS
    Azure vaults with vaulted backups use the declared storage redundancy (4.2.2(c)).

    .DESCRIPTION
    Azure Resource Graph supplies Recovery Services vaults, Backup vaults, protected items, backup instances and
    their policies. The test lists empty vaults without assessing them and skips when none has a visible item.
    Managed disk snapshots remain outside vault storage. File shares require a vault retention policy and Data
    Protection instances a VaultStore rule to establish vaulted protection. If only operational copies are
    visible or the tier is unclear, investigate. With at least one identified vaulted backup, the vault must
    match Nis2.BackupStorageRedundancy exactly. ZoneRedundant spreads copies across zones. GeoRedundant adds a
    copy in a second region. Neither substitutes for the other. An unreadable redundancy requires investigation.
    The result covers only the Azure resources this connection can read.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1072',
        Title = 'Azure vaults with vaulted backups use the declared storage redundancy (4.2.2(c))',
        Product = 'azure',
        Feature = 'backup',
        Area = 'infrastructure',
        ResourceType = 'AzureResource',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1490',
        Control = ('eu-2024-2690:4.2.2(c)'),
        Service = 'Azure',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Required storage redundancy the entity's backup copies need, ZoneRedundant or GeoRedundant.
        [MaesterParameter(Setting = 'Nis2.BackupStorageRedundancy')]
        [ValidateSet('ZoneRedundant', 'GeoRedundant')]
        [string] $BackupStorageRedundancy
    )

    if (-not $PSBoundParameters.ContainsKey('BackupStorageRedundancy')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.BackupStorageRedundancy is not set. Declare the storage redundancy your backup copies need, ZoneRedundant or GeoRedundant, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.BackupStorageRedundancy": "GeoRedundant" } }` with the redundancy your backup plan sets for the distance from the main site. The test cannot guess which distance the entity needs.'
        return $null
    }

    $known = 'locallyredundant', 'zoneredundant', 'georedundant'
    try {
        $vaults = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | where type in~ ('microsoft.recoveryservices/vaults', 'microsoft.dataprotection/backupvaults') | project id = tolower(id), name, type = tolower(type), rsv = tostring(properties.redundancySettings.standardTierStorageRedundancy), bvs = properties.storageSettings | order by id asc")
        $items = @(Invoke-MtAzureResourceGraphRequest -Query "RecoveryServicesResources | where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems' | project id, vault = tostring(split(tolower(id), '/backupfabrics/')[0]), backupType = tostring(properties.backupManagementType), pid = tolower(tostring(properties.policyId)) | order by id asc")
        $instances = @(Invoke-MtAzureResourceGraphRequest -Query "RecoveryServicesResources | where type =~ 'microsoft.dataprotection/backupvaults/backupinstances' | project id, vault = tostring(split(tolower(id), '/backupinstances/')[0]), source = tostring(properties.dataSourceInfo.datasourceType), pid = tolower(tostring(properties.policyInfo.policyId)) | order by id asc")
        $policies = @(Invoke-MtAzureResourceGraphRequest -Query "RecoveryServicesResources | where type in~ ('microsoft.recoveryservices/vaults/backuppolicies', 'microsoft.dataprotection/backupvaults/backuppolicies') | project id = tolower(id), files = properties.vaultRetentionPolicy, rules = properties.policyRules | order by id asc")
    } catch {
        $code = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($code -notin 401, 403) { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_; return $null }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph denied access ($code). Check the Reader role on the subscriptions."
        return $null
    }
    if ($vaults.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No Recovery Services vault and no Backup vault can be read with this connection.'
        return $null
    }

    $wanted = $BackupStorageRedundancy.ToLowerInvariant()
    $vaultedPolicies = @{}
    foreach ($policy in $policies) {
        if ($policy.files -or @($policy.rules | Where-Object {
                    $_.dataStore.datastoreType -eq 'VaultStore' -or 'VaultStore' -in $_.lifecycles.sourceDataStore.dataStoreType
                }).Count) { $vaultedPolicies[$policy.id] = $true }
    }
    $occupied = @{}
    $vaulted = @{}
    foreach ($item in $items) {
        $occupied[$item.vault] = $true
        if ($item.backupType -in 'AzureIaasVM', 'AzureWorkload', 'MAB', 'DPM', 'AzureBackupServer' -or $vaultedPolicies[[string]$item.pid]) {
            $vaulted[$item.vault] = $true
        }
    }
    foreach ($instance in $instances) {
        $occupied[$instance.vault] = $true
        if ($instance.source -ne 'Microsoft.Compute/disks' -and $vaultedPolicies[[string]$instance.pid]) {
            $vaulted[$instance.vault] = $true
        }
    }
    $rows = @(foreach ($v in $vaults) {
            # A Backup vault lists its storage settings by datastore: the one of the vault itself is VaultStore.
            $value = if ($v.rsv) { [string]$v.rsv } else { [string](@($v.bvs | Where-Object { [string]$_.datastoreType -eq 'VaultStore' })[0].type) }
            $state = if (-not $occupied[$v.id]) {
                'Listed: no visible backup item'
            } elseif (-not $vaulted[$v.id]) {
                'Check: operational copies only or tier unknown'
            } elseif ($value.ToLowerInvariant() -notin $known) {
                "Check: redundancy $(if ($value) { $value } else { 'not read' })"
            } elseif ($value.ToLowerInvariant() -eq $wanted) {
                "Yes: $value"
            } else {
                "No: $value"
            }
            [pscustomobject]@{ Name = [string]$v.name; Type = [string]$v.type; State = $state }
        })

    $lead = "A pass supports point 4.2.2(c) for vaults with identified vaulted backups. Their storage setting matches Nis2.BackupStorageRedundancy. This says nothing about operational copies or other backup tools. The result covers only the Azure resources this connection can read."
    $facts = "Declared: $BackupStorageRedundancy; read: $(Format-MtNis2Count -Count $rows.Count -Singular 'vault' -Plural 'vaults')."
    $table = "| Vault | Type | Result |`n| --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object { if ($_.State -like 'No:*') { 0 } elseif ($_.State -like 'Check*') { 1 } else { 2 } }, State | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $($r.Type) | $(Get-MtSafeMarkdown -Text $r.State) |`n" }
    if (-not @($rows | Where-Object { $_.State -notlike 'Listed*' }).Count) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable -Result "No vault has a visible backup item.`n`n$table"
        return $null
    }
    if (@($rows | Where-Object { $_.State -like 'No:*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one vault keeps its copies with a different redundancy (50 at most below).`n`n$facts`n`n$table"
        return $false
    }
    if (@($rows | Where-Object { $_.State -like 'Check*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nAt least one vault needs a check (Check below).`n`n$facts`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. Every assessed vault uses $BackupStorageRedundancy storage.`n`n$facts`n`n$table"
    return $true
}
