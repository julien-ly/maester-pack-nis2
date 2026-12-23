function Test-MtNis2BackupVaultSoftDelete {
    <#
    .SYNOPSIS
    Runs MT.1065 as technical evidence for point 4.2.2(d) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 4.2.2(d) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities lay down
    backup plans which include appropriate physical and logical access controls to backup copies, in accordance with
    the asset classification level. MT.1065 lists the Recovery Services vaults through Azure Resource Graph, reads
    the backup configuration of each and, from Maester 3.1.0, passes when soft delete (`softDeleteFeatureState`) is
    `Enabled` or `AlwaysON` on all of them; a vault whose configuration cannot be read is not counted as protected.
    Backup copies held in Recovery Services vaults cannot be removed at once: a deleted copy is kept for a retention
    period and can be recovered. Who can reach the copies, immutability, multi-user authorisation and backups
    outside Azure Backup are not read. Point 4.2.2(d) asks for access controls to backup copies. Soft delete
    protects them from deletion, whoever deletes them: reading it as one of those controls is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1052',
        Title = 'Soft delete protects the backup copies of every Recovery Services vault (4.2.2(d))',
        Product = 'azure',
        Feature = 'backup',
        Area = 'data-protection',
        ResourceType = 'AzureResource',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1490', 'T1485'),
        Control = ('eu-2024-2690:4.2.2(d)'),
        Service = 'Azure',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    # Maester 3.0.0 reads enhancedSecurityState in MT.1065, which fails AlwaysON and ignores an unreadable vault; #2828 fixes it in 3.1.0.
    $mt = @(Get-Module Maester | Sort-Object Version -Descending)[0]
    # #2828 entered in 3.1.0-preview03 and #2890 in preview13: a preview of 3.1.0 before preview13 still has the earlier MT.1065.
    $pre = if ($mt) { [string]$mt.PrivateData.PSData.Prerelease } else { '' }
    $early = $mt -and $mt.Version -eq [version]'3.1.0' -and $pre -match '(?i)^preview(\d+)$' -and [int]$Matches[1] -lt 13
    if ($mt -and ($mt.Version -lt [version]'3.1.0' -or $early)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Maester $($mt.Version)$(if ($pre) { "-$pre" }) reads enhancedSecurityState in MT.1065, which fails a vault whose soft delete is AlwaysON and ignores a vault it cannot read. Pull request #2828 (https://github.com/maester365/maester/pull/2828) fixes it in Maester 3.1.0: run this test with Maester 3.1.0 or later, or a preview from 3.1.0-preview13."
        return $null
    }
    # MT.1065 passes when there is no Recovery Services vault to read: the test is skipped instead.
    try {
        $vaults = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | where type =~ 'Microsoft.RecoveryServices/vaults' | project id | order by id asc")
    } catch {
        $code = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($code -notin 401, 403) { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_; return $null }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph denied access ($code). Check the Reader role on the subscriptions."
        return $null
    }
    if ($vaults.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable -Result 'This Azure connection reads no Recovery Services vault.'
        return $null
    }

    Invoke-MtNis2BuiltInCheck -Id 'MT.1065' -Scope 'The result covers only the Azure resources this connection can read. Systems outside this Microsoft environment are outside the test.' -Reading 'A pass supports point 4.2.2(d) for the backup copies in Recovery Services vaults: soft delete protects them on every vault this connection can read.'
}
