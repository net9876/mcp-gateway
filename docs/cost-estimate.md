# Cost estimate: Azure lab (M4, DEC-11)

Prices are USD retail, pay-as-you-go, region **eastus**, from the [Azure Retail Prices API](https://prices.azure.com/api/retail/prices). They were checked on **2026-12-11**. A month is 730 hours (2,628,000 s), and VAT and discounts are not included.

The purpose is to choose a budget amount, which Andrey decides (DEC-11). The budget resource in Terraform stays off until `budget_amount` is set.

## Unit prices used

| Resource | Meter | Price |
|---|---|---|
| Container Apps (Consumption) | vCPU active / idle | $0.000024 / $0.000003 per vCPU-second |
| | Memory, active and idle | $0.000003 per GiB-second |
| | Requests (from outside the environment) | $0.40 per million |
| | Monthly free grant per subscription | 180,000 vCPU-s, 360,000 GiB-s, 2 M requests. Shared with MiniBank's Container Apps, so it is **not** subtracted below |
| PostgreSQL Flexible Server | Burstable B1ms compute | $0.017 per hour |
| | Storage | $0.115 per GB-month (32 GB provisioned) |
| | Backup storage | $0.095 per GB-month above the free amount (100 % of provisioned storage), so ~$0 |
| Container Registry Basic | Registry unit | $0.1666 per day (10 GB included) |
| | ACR Tasks (`az acr build`) | First 6,000 vCPU-s free, then $0.0001 per vCPU-second. One deploy is ~400 s |
| Key Vault Standard | Operations | $0.03 per 10,000 |
| Log Analytics (MiniBank's workspace) | Analytics logs ingestion | $2.30 per GB after 5 GB free per billing account |

Replica sizes come from `infra/terraform/modules/lab_platform`:

| App | Size |
|---|---|
| Data plane (gateway plus OPA) | 0.75 vCPU, 1.5 GiB |
| Control plane | 0.5 vCPU, 1 GiB |
| server-everything | 0.5 vCPU, 1 GiB |
| everything-stdio (stdio host, M5c) | 0.25 vCPU, 0.5 GiB; scales to zero, about $0.27 for 10 active hours; not in the totals below |

## Monthly cost in three states

| Resource | Running 24×7, busy (worst case) | Running 24×7, idle, min 1 replica | Typical tests, scale to zero | Stopped (`lab-stop`) |
|---|---|---|---|---|
| Data plane | $59.13 | $17.74 | $1.62 (20 h active) | $0 |
| Control plane | $39.42 | $11.83 | $0.54 (10 h) | $0 |
| server-everything | $39.42 | $11.83 | $0.54 (10 h) | $0 |
| PostgreSQL B1ms compute | $12.41 | $12.41 | $12.41 | $0 |
| PostgreSQL storage, 32 GB | $3.68 | $3.68 | $3.68 | $3.68 |
| Container Registry Basic | $5.07 | $5.07 | $5.07 | $5.07 |
| Key Vault | <$0.05 | <$0.05 | <$0.05 | $0 |
| Log Analytics (gateway share) | ~$5 (2 GB) | ~$2 | ~$1 | $0 |
| **Total** | **~$164** | **~$65** | **~$25** | **~$9** |

Notes:

- **"Typical tests"** uses the defaults: min 0 replicas, so the apps cost nothing when nobody calls them, and PostgreSQL runs all month. That state is ~$25. With `lab-stop` between test sessions, keeping PostgreSQL up only about 40 hours a month, it drops to **~$13**. With the free grant, the Container Apps lines in that column are probably $0.
- **Destroyed** (`lab-destroy`) costs $0. The Entra app registrations that remain are free.
- **Stopped** PostgreSQL still bills its storage. Azure restarts a stopped server after 7 days (rerun `lab-stop`, or destroy).
- The price list also has an **"Environment Management Hour"** meter for Container Apps at $0.10 per hour, which would be $73 a month. Microsoft's billing documentation charges a management fee only for environments with a **Dedicated** workload profile; this environment has none. That fee is therefore not counted. It should be confirmed on the first invoice.
- **Excluded:** MiniBank's own resources, outbound data transfer (negligible at lab volume), and later milestones: Azure Managed Redis (M5) and any Defender plans. The audit export (M6e) adds a Standard LRS storage account holding a few MB, and one Container Apps job run a day of about a minute, inside the free grant: under $0.10 a month at lab volume.

## Suggested budget

A monthly budget of **$40** fits the typical state with headroom. Its 80 % forecast alert fires early if something is left running at min 1 replica. The 24×7 busy state would exceed it within about a week.

To set it:

```
terraform apply -var budget_amount=40 -var 'budget_contact_emails=["you@example.com"]'
```

The budget covers resources tagged `component=mcp-gateway` only.
