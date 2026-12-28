function Get-MtNis2OutlookEvidence {
    <#
    .SYNOPSIS
    Checks Outlook on the first submission policy cached by the Teams check.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    try {
        $p = Get-MtExo -Request ReportSubmissionPolicy -ErrorAction Stop | Select-Object -First 1
    } catch {
        if ((Get-MtNis2HttpStatus -ErrorRecord $_) -notin 401, 403) { throw 'The cached submission policy could not be read.' }
        return [pscustomobject]@{ Id = 'Outlook'; Result = 'Skipped'; Body = 'Access to the report submission policy was denied.' }
    }
    $fields = if ($p -is [System.Collections.IDictionary]) { $p.Keys } else { $p.PSObject.Properties.Name }
    $missing = $false
    $failed = @()
    foreach ($kind in 'Junk', 'NotJunk', 'Phish') {
        $switchName = "Report$($kind)ToCustomizedAddress"
        $listName = "Report$($kind)Addresses"
        if ($switchName -notin $fields -or $p.$switchName -isnot [bool]) { $missing = $true }
        elseif (-not $p.$switchName) { $failed += $switchName }
        if ($listName -notin $fields) { $missing = $true }
        elseif (-not @($p.$listName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count) { $failed += $listName }
    }
    $addresses = @($p.ReportJunkAddresses) + @($p.ReportNotJunkAddresses) + @($p.ReportPhishAddresses) + @($p.ReportChatMessageAddresses)
    $unique = @($addresses | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
    if ($failed) {
        $result = 'Failed'
        $body = 'Check the following Outlook settings. ' + ($failed -join ', ')
    } elseif ($missing) {
        $result = 'Error'
        $body = 'The cached policy lacks a required Outlook setting.'
    } else {
        $result = 'Passed'
        $body = 'All three types of Outlook reports have custom destinations.'
    }
    if ($unique.Count -gt 1) { $body += ' Different addresses are configured.' }
    if ($p.EnableReportToMicrosoft -eq $true) { $body += ' Outlook also sends reports to Microsoft.' }
    [pscustomobject]@{ Id = 'Outlook'; Result = $result; Body = $body }
}
