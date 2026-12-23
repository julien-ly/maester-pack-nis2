Point 6.7.2(f) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities explicitly forbid or deactivate unneeded connections and services.

**What the check evaluates.** [AD-DC-02](https://maester.dev/docs/tests/AD-DC-02) reads `EnableSMB1Protocol` on `MSFT_SmbServerConfiguration` through PowerShell remoting. The pack compares the responses with the list of domain controllers in the forest. A short name identifies a controller only if it is unique in that inventory.

The account used by `Connect-Maester` needs WinRM access to the PowerShell endpoint and permission to read the SMB configuration on each controller. From a computer outside the domain, check the HTTPS listener or the applicable WinRM `TrustedHosts` entry. If a session fails, check name resolution, network access, firewall rules and the permissions of the account.

**What a pass supports.** Every controller listed in the forest returned a readable setting and had SMBv1 disabled. This supports point 6.7.2(f) for the SMB server on those controllers. Member servers, workstations and SMB clients are outside this check.

An enabled SMBv1 server fails the test. If none is enabled among the responses but a controller is missing, investigate that controller. The test skips if no configuration is returned or if the inventory is unavailable and there is no evidence of an enabled server.

**Interpretation.** The point leaves to the entity which connections and services it does not need. The check reads one that the guidance of Microsoft names: reading it in place of the entity's decision is ours.

**What a fail means.** SMBv1 is enabled on at least one domain controller. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [AD-DC-02](https://maester.dev/docs/tests/AD-DC-02).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.7.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [AD-DC-02 on maester.dev](https://maester.dev/docs/tests/AD-DC-02)

<!--- Results --->
%TestResult%
