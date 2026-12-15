function Test-MtNis2BackupStorageRedundancy {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 4.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 4.2.2(c) asks the relevant entities to keep backup copies in secure storage locations, online or offline,
    separate from the network of the system and at a sufficient distance from the main site to escape a disaster
    there. The entity declares in Nis2.BackupStorageRedundancy the least storage redundancy that its backup copies
    need: ZoneRedundant, copies in several availability zones of the region, or GeoRedundant, copies also in the
    paired region. For each Recovery Services vault and each Backup vault, the test reads the redundancy of its
    storage, for a Backup vault that of its VaultStore datastore, ordered LocallyRedundant, ZoneRedundant,
    GeoRedundant. GeoRedundant counts as at least ZoneRedundant because it keeps copies in another region; it does
    not spread the copies across the zones of the primary region. A vault passes when its redundancy is the declared
    one or stronger, and fails when it is weaker. It asks for investigation when a vault has no redundancy that the
    test can read. Where the copies sit in the network, the archive tier, the immutability of the vault and backups
    made with other tools are not read. The Azure backup vaults keep their copies with the storage redundancy the
    entity sets: in several zones, or also in a second region. The distance between the regions, the separation of
    the copies from the network of the system, and other backup tools are not read. Point 4.2.2(c) asks that backup
    copies be kept in secure locations far enough from the main site to escape a disaster there. The test reads the
    storage redundancy of the vaults: reading zone or geo redundancy as that distance is ours, and it does not show
    that the copies sit outside the network of the system.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1072',
        Title = 'Azure backup vaults keep their copies with at least the storage redundancy the entity sets (4.2.2(c))',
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
        # Least storage redundancy the entity's backup copies need, ZoneRedundant or GeoRedundant.
        [MaesterParameter(Setting = 'Nis2.BackupStorageRedundancy')]
        [ValidatePattern('^(ZoneRedundant|GeoRedundant)$')]
        [string] $BackupStorageRedundancy
    )

    if (-not $PSBoundParameters.ContainsKey('BackupStorageRedundancy')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.BackupStorageRedundancy is not set. Declare the least storage redundancy your backup copies need, ZoneRedundant or GeoRedundant, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.BackupStorageRedundancy": "GeoRedundant" } }` with the redundancy your backup plan sets for the distance from the main site. The test cannot guess which distance the entity needs.'
        return $null
    }

    $rank = @{ 'locallyredundant' = 1; 'zoneredundant' = 2; 'georedundant' = 3 }
    try {
        $vaults = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | where type in~ ('microsoft.recoveryservices/vaults', 'microsoft.dataprotection/backupvaults') | project name, type = tolower(type), rsv = tostring(properties.redundancySettings.standardTierStorageRedundancy), bvs = properties.storageSettings")
    } catch {
        $why = ([string]$_.Exception.Message -split "`n")[0]; if ($why.Length -gt 300) { $why = $why.Substring(0, 300) + '...' }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph could not be read: Maester is not connected to Azure, or the query was refused; the connection needs Reader on the subscriptions. The error: $why"
        return $null
    }
    if ($vaults.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No Recovery Services vault and no Backup vault can be read with this connection.'
        return $null
    }

    $wanted = $rank[$BackupStorageRedundancy.ToLowerInvariant()]
    $rows = @(foreach ($v in $vaults) {
            # A Backup vault lists its storage settings by datastore: the one of the vault itself is VaultStore.
            $value = if ($v.rsv) { [string]$v.rsv } else { [string](@($v.bvs | Where-Object { [string]$_.datastoreType -eq 'VaultStore' })[0].type) }
            $state = if (-not $rank.ContainsKey($value.ToLowerInvariant())) {
                "Check: redundancy $(if ($value) { $value } else { 'not read' })"
            } elseif ($rank[$value.ToLowerInvariant()] -ge $wanted) {
                "Yes: $value"
            } else {
                "No: $value"
            }
            [pscustomobject]@{ Name = [string]$v.name; Type = [string]$v.type; State = $state }
        })

    $lead = "A pass supports point 4.2.2(c) for Azure Backup: every vault read keeps its copies with at least the redundancy in Nis2.BackupStorageRedundancy. Subscriptions that this Azure connection cannot read, and backups made with other tools, are not read."
    $facts = "Declared: $BackupStorageRedundancy; read: $(Format-MtNis2Count -Count $rows.Count -Singular 'vault' -Plural 'vaults')."
    $table = "| Vault | Type | Result |`n| --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object State | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $($r.Type) | $(Get-MtSafeMarkdown -Text $r.State) |`n" }
    if (@($rows | Where-Object { $_.State -like 'No:*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one vault keeps its copies with a weaker redundancy (50 at most below).`n`n$facts`n`n$table"
        return $false
    }
    if (@($rows | Where-Object { $_.State -like 'Check*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nAt least one vault needs a check (Check below).`n`n$facts`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. Every vault read keeps its copies with at least $BackupStorageRedundancy storage.`n`n$facts`n`n$table"
    return $true
}
