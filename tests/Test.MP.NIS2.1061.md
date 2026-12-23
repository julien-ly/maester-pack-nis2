Points 1.1.1(h) and 12.2.2(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 ask that the relevant entities set out in their policy on the security of network and information systems the documentation to keep and the duration of its retention (1.1.1(h)) and lay down rules for the safe use, safe storage, safe transport and irretrievable deletion and destruction of the assets (12.2.2(b)).

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the retention policies of Microsoft Purview and their rules through Security & Compliance PowerShell. The entity declares in `Nis2.RetentionPeriods` the locations that its documentation policy covers and the minimum number of days it sets for each. For each location, the test looks for a retention policy that is enabled, enforced and distributed, applies to the whole location with no exception, and has a rule without a query (`ContentMatchQuery`) that keeps content, alone or before deleting it, for at least that number of days or without limit. It fails when no policy does so. It asks for investigation when the only candidates apply to part of the location, through specific locations, exceptions, adaptive scopes, a rule with a query, or, for Microsoft 365 groups, `Applications` that do not name both Exchange and SharePoint (empty `Applications` is the default, which Microsoft documents as both), which the test cannot compare with the documentation the entity means, or when their distribution has not succeeded. It also reports whether a rule deletes content at the end of its period. A location declared twice skips the test; a value that the setting's pattern refuses ends the test in error before it runs. Rules that publish or apply retention labels are not read.

Retention policies need Microsoft 365 E3 or an equivalent licence, and reading them needs a role with access to retention, such as View-Only Retention Management or Compliance Administrator. The Regulation sets no period: the test reads `Nis2.RetentionPeriods`, a list of `Location=Days` values, the location among `Exchange`, `SharePoint`, `OneDrive`, `Microsoft365Groups`, `TeamsChats` and `TeamsChannels` and the days from 1 to 36500, and is skipped when it gets none.

**What a pass supports.** For the locations that the entity declares, a Microsoft Purview retention policy keeps the whole content of each location at least as long as the entity sets. Which documents the entity counts as documentation, retention labels, and content outside Microsoft 365 are not read. This is technical evidence for 1.1.1(h) and 12.2.2(b), within that scope. Systems and services outside this Microsoft 365 tenant are not read.

**Interpretation.** Point 1.1.1(h) asks the policy to set which documentation is kept and for how long, and point 12.2.2(b) to lay down rules for storage and irretrievable deletion. The test reads that Microsoft Purview applies a period to whole locations: reading that setting as the application of the entity's periods is ours, and the deletion column is reported, not judged.

**What a fail means.** No enabled, enforced and distributed retention policy keeps the whole of at least one declared location for the declared period. Read the details under **What Maester found**.

A rule with `ExcludedItemClasses` or a content query supplies partial evidence. An adaptive scope needs review even when the static location list is empty. The SharePoint location excludes sites linked to Microsoft 365 groups. Include `Microsoft365Groups` to check them.

#### Remediation action

Create or adjust a retention policy in Microsoft Purview, Data lifecycle management, that applies to the whole location with a period at least equal to the one the documentation policy sets, or correct Nis2.RetentionPeriods.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, points 1.1.1 and 12.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
