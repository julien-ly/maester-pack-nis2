function Test-MtNis2SharedMailboxSignInBlocked {
    <#
    .SYNOPSIS
    Runs CIS.M365.1.2.2 as technical evidence for point 11.5.3 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.5.3 asks the relevant entities to only permit identities assigned to multiple persons, such as
    shared identities, where they are necessary for business or operational reasons and are subject to an
    explicit approval process and documentation, and to take them into account in the cybersecurity risk
    management framework. CIS.M365.1.2.2 lists the shared mailboxes of Exchange Online, reads in Microsoft Graph
    whether the Microsoft Entra user account of each one is enabled, and passes when none of the accounts
    returned is. Before running the check the test verifies that each mailbox has a matching account with a
    Boolean accountEnabled value. Otherwise it asks for investigation. The check is skipped when the tenant
    has no shared mailbox. A pass supports 11.5.3 for shared mailboxes only: their accounts cannot sign in, so
    the people who use a shared mailbox do so with their own accounts. It does not read other accounts that
    several people use, nor the approval process, the documentation or the risk assessment.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1015',
        Title = 'No shared mailbox allows a direct sign-in (11.5.3)',
        Product = 'microsoft-365',
        RelatedProduct = 'exchange',
        Feature = 'teams-and-groups',
        Area = 'access-control',
        ResourceType = 'Mailbox',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1078.004',
        Control = ('eu-2024-2690:11.5.3'),
        Service = ('ExchangeOnline', 'Graph'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $reading = 'A pass supports point 11.5.3 for shared mailboxes. None of their accounts can sign in directly. Other shared accounts are outside the scope of this check.'

    try {
        $mailboxes = @(Get-MtExo -Request EXOSharedMailbox -ErrorAction Stop | Where-Object { $_ })
    } catch {
        # A restricted Exchange session may not expose Get-EXOMailbox.
        $code = Get-MtNis2HttpStatus -ErrorRecord $_
        $denied = if ($code -gt 0) { $code -in 401, 403 } else { [string]$_ -match '(?i)\b(401|403)\b|Unauthorized|Forbidden' -or
            $_.Exception -is [System.Management.Automation.CommandNotFoundException] -or
            [string]$_ -match "CommandNotFoundException|The term .Get-EXOMailbox. (?:is not recognized|isn['’]t recognized)" }
        if ($denied) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Exchange denied access or Get-EXOMailbox is unavailable. Check View-Only Recipients and View-Only Configuration, or Global Reader.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }
    try {
        $ids = @($mailboxes | ForEach-Object { [string]$_.ExternalDirectoryObjectId } | Where-Object { $_ } | Select-Object -Unique)
        $found = @()
        if ($ids.Count -gt 0) {
            try {
                $found = @(Invoke-MtGraphRequest -RelativeUri 'users' -UniqueId $ids -Select 'id', 'displayName', 'userPrincipalName', 'accountEnabled' | Where-Object { $_ })
            } catch {
                if (-not ((Get-MtNis2HttpStatus -ErrorRecord $_) -eq 404 -and $ids.Count -eq 1)) { throw }
            }
        }
    } catch {
        if ((Get-MtNis2HttpStatus -ErrorRecord $_) -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading shared mailbox accounts requires User.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }
    $known = @($found | Where-Object { $_.accountEnabled -is [bool] } | ForEach-Object { ([string]$_.id).ToLowerInvariant() })
    $unmatched = @($mailboxes | Where-Object { -not [string]$_.ExternalDirectoryObjectId -or ([string]$_.ExternalDirectoryObjectId).ToLowerInvariant() -notin $known })
    if ($unmatched.Count -gt 0) {
        $table = "| Shared mailbox |`n| --- |`n"
        foreach ($m in @($unmatched | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text ([string]$m.DisplayName)) |`n" }
        $count = Format-MtNis2Count -Count $unmatched.Count -Singular 'shared mailbox' -Plural 'shared mailboxes'
        $all = Format-MtNis2Count -Count $mailboxes.Count -Singular 'shared mailbox' -Plural 'shared mailboxes'
        Add-MtTestResultDetail -Result "$reading This run needs investigation. Of $all, $count lacked a matching account or a Boolean accountEnabled value. Check that Exchange and Graph use the same tenant. Up to 50 mailboxes are listed below.`n`n$table" -Investigate
        return $null
    }

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.1.2.2' -Reading $reading
}
