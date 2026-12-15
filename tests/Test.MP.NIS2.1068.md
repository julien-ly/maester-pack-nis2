Point 6.8.2(h) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities separate the production systems for the relevant entities' services from systems used in development and testing, including backups.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads, through Azure Resource Graph, the virtual networks and their peerings, and the items that Recovery Services vaults back up. The entity declares in `Nis2.SubscriptionEnvironments` which Azure subscriptions run production and which run development and test. The test is skipped, with the subscription named, when a declared subscription cannot be read through this Azure connection, or when one is declared both ways. It fails when a virtual network of a production subscription is peered with a virtual network of a development and test subscription, in either direction, when a Recovery Services vault of one kind backs up a resource of the other kind, or when one vault, in any subscription, backs up resources of both kinds. It asks for investigation when a virtual network in a subscription that the entity did not declare, such as a shared hub, is peered with both kinds, since traffic may pass through it. It passes otherwise. Peerings are read whatever their state. Not read: connections through VPN gateways, Virtual WAN hubs, private endpoints across subscriptions, network security groups or firewalls, and Backup vaults of Azure Backup (Data Protection).

The test needs no licence; reading needs the Reader role on the declared subscriptions. The test reads `Nis2.SubscriptionEnvironments`, a list of `SubscriptionId=Production` or `SubscriptionId=NonProduction` values, and is skipped until it names at least one subscription of each kind.

**What a pass supports.** No direct virtual network peering and no Azure Backup vault joins the production subscriptions that the entity declares with its development and test subscriptions. Routes through shared hubs, gateways or the internet, and separation inside a subscription, are not read. This is technical evidence for 6.8.2(h), within that scope. Subscriptions that the entity does not declare are read only for the Recovery Services vaults that back up its declared subscriptions; subscriptions this Azure connection cannot read, and systems outside Azure, are not read.

**Interpretation.** Point 6.8.2(h) asks that production systems be separated from development and testing systems, backups included. The test reads that declared subscriptions share no peering and no backup vault: reading the absence of these links as separation is ours, and it says nothing of other paths between them.

**What a fail means.** A virtual network peering, or a Recovery Services vault, links a production subscription with a development and test subscription. Read the details under **What Maester found**.

#### Remediation action

Remove the peerings between production and development and test virtual networks, and back up each kind of subscription with a vault of the same kind; route shared services through a hub that does not forward traffic between the two.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.8.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
