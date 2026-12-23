Point 6.8.2(h) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities separate the production systems for the relevant entities' services from systems used in development and testing, including backups.

Nis2.SubscriptionEnvironments labels each subscription Production or NonProduction. Azure Resource Graph supplies subscriptions, virtual networks, peerings, network managers and Recovery Services backup items. A direct peering across the two environments fails the test only when its state is `Connected`. Any other state or a missing state requires investigation. A vault linking the two environments fails the test. A shared hub peered with both or any visible Virtual Network Manager requires investigation. Managed connectivity can exist without a conventional peering. The test includes visible links through undeclared subscriptions. It skips declarations that conflict or name an unreadable subscription. It excludes VPNs, Virtual WAN hubs, private endpoints, network security groups, firewalls and Data Protection Backup vaults.

The test needs no licence; reading needs the Reader role on the declared subscriptions. The test reads `Nis2.SubscriptionEnvironments`, a list of `SubscriptionId=Production` or `SubscriptionId=NonProduction` values, and is skipped until it names at least one subscription of each kind.

**What a pass supports.** A pass supports point 6.8.2(h). No visible peering or Recovery Services vault links production with development or test in Nis2.SubscriptionEnvironments. Connections through other mechanisms remain outside the test. The result covers only the Azure resources this connection can read. With Reader on one resource group, even a visible subscription can return only part of its inventory. Azure Resource Graph errors 401 and 403 skip the test. Other errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 6.8.2(h) asks that production systems be separated from development and testing systems, backups included. The test reads that declared subscriptions share no peering and no backup vault: reading the absence of these links as separation is ours, and it says nothing of other paths between them.

**What a fail means.** A connected virtual network peering, or a Recovery Services vault, links a production subscription with a development and test subscription. Read the details under **What Maester found**.

#### Remediation action

Remove the peerings between production and development and test virtual networks, and back up each kind of subscription with a vault of the same kind; route shared services through a hub that does not forward traffic between the two.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.8.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Azure Resource Graph permissions](https://learn.microsoft.com/azure/governance/resource-graph/overview#permissions-in-azure-resource-graph)
- [Virtual Network Manager connectivity](https://learn.microsoft.com/azure/virtual-network-manager/concept-connectivity-configuration)

<!--- Results --->
%TestResult%
