# Multi-Tenant Food Stall POS & Databricks Medallion Lakehouse

## Motivation & Vision

I am an Actuarial Science student specializing in Data Science—focused on mathematical statistics, data analysis, and feature engineering using Python and SQL. Rather than filling my GitHub portfolio with isolated toy datasets, I built an end-to-end production data system from operational capture through analytical business intelligence and financial control.

What started as a custom system for my uncle's taqueria (**Carnitas El Jarocho**) has evolved into a **multi-tenant food-stall lakehouse** where each stall operates as an isolated instance (`tenant_id`, `tipo_local`), pairing an external serverless edge gateway with a unified **Databricks Medallion Lakehouse** (`Bronze -> Silver -> Gold`) in Unity Catalog (`pos_lakehouse.core`):

- **Multi-Tenant Data Isolation & Remote Configuration**: Terminal activations, per-stall catalogs, pricing, and floor layouts are isolated per `tenant_id` and synced to activated devices.
- **Event-Driven Operational Ingestion**: Closed orders, cancellations, and accounting movements land as tenant-isolated JSON documents in Unity Catalog Volumes (`raw_cierres`, `raw_contaduria`) with idempotent keys and deduplication.
- **Liquid-Clustered Medallion Lakehouse & Lossless Backfill**: Historical JSON archives from `/Volumes/jarocho/jarochotacos/*` are backfilled read-only into `pos_lakehouse.core` (`tenant_id = 'el_jarocho'`), clustered by `(tenant_id, fecha_operativa)`, and materialized incrementally into per-tenant Gold serving files (`/Volumes/pos_lakehouse/core/gold/tenants/{tenant_id}/tablero_app.json`).

---

## Repository Structure (`main` branch)

```text
DataBricks-solutions-taqueria/
├── Pipeline_Medallion_El_Jarocho.ipynb   # Multi-tenant Databricks Medallion pipeline (Python, PySpark, SQL)
├── index.html                            # Compiled offline-first POS, Analytics & Accounting web client
├── sw.js                                 # Root-scoped Service Worker for offline PWA caching
├── pwa/
│   ├── manifest.json                     # Web App Manifest
│   └── icon.png                          # Application launcher icon
├── .gitattributes                        # Language-detection rules for static web assets
├── .gitignore                            # Local notebook and OS exclusions
└── README.md                             # Analytical pipeline and architecture documentation
```

> The compiled web client (`index.html`) connects to an external serverless edge gateway and is published via an external build pipeline. For the profile-wide publishing architecture, see [how-this-profile-works-](https://github.com/eulisseymontes-RQM/how-this-profile-works-).

---

## System Data Flow

```mermaid
flowchart LR
    A["POS Web Client (Offline PWA + Outbox)"] -->|"Operational & Accounting JSON"| B["External Edge Gateway"]
    B -->|"Land *.json per tenant_id"| C1["Unity Catalog Volume: raw_cierres/{tenant_id}"]
    B -->|"Land *.json per tenant_id"| C2["Unity Catalog Volume: raw_contaduria/{tenant_id}"]
    C0["Legacy El Jarocho Volumes (Read-Only Backfill)"] -->|"Auto Loader (tenant_id='el_jarocho')"| D1["Bronze: bronze_cierres_raw / bronze_contaduria_raw"]
    C1 -->|"Auto Loader (cloudFiles)"| D1
    C2 -->|"Auto Loader (cloudFiles)"| D1
    D1 -->|"PySpark / Spark SQL (Liquid Clustered)"| E["Silver: Deduplicated Multi-Tenant Facts"]
    E -->|"Aggregations & Cross-Stall Metrics"| F["Gold: 10 Multi-Tenant Delta Tables"]
    F -->|"Incremental Export"| G["Volume: gold/tenants/{tenant_id}/tablero_app.json"]
    G -->|"Authenticated Serving"| B
    B -->|"Analytics & Accounting KPIs"| A
```

---

## Databricks Medallion Pipeline (`Pipeline_Medallion_El_Jarocho.ipynb`)

The analytical lakehouse runs in Unity Catalog (`pos_lakehouse.core`) across four managed volumes (`raw_cierres`, `raw_contaduria`, `metadata`, `gold`):

- **Block 0 — Infrastructure & Controlled Replay**:
  Provisions `pos_lakehouse.core`, managed volumes, and checkpoints. Includes `MIGRAR_HISTORICO_JAROCHO = True` (read-only historical ingestion from `/Volumes/jarocho/jarochotacos/*`) and `EJECUTAR_RESET_COMPLETO = False` (drops Delta tables and clears checkpoints without deleting Volume files).
- **Block 1 — Multi-Tenant Bronze Layer (`bronze_cierres_raw`, `bronze_contaduria_raw`)**:
  Uses **Databricks Auto Loader (`cloudFiles`)** with `recursiveFileLookup=true`, explicit `StructType` schemas, Liquid Clustering `CLUSTER BY (tenant_id, ingestado_en_servidor)`, and per-run affected-tenant tracking.
- **Block 2 — Multi-Tenant Silver Layer**:
  Deduplicates orders, cancellations, daily expenses, fixed expenses, and weekly supply lists strictly per `(tenant_id, entity_id)` with Liquid Clustering `(tenant_id, fecha_operativa)`. Normalizes base SKUs, meat cuts (`silver_ordenes_carnes_detalle`), soft-drink flavors, Mexican *Quincena* payday segments, and unified JSON arrays (`rentas_json`, `sueldos_json`, `suscripciones_json`) in `silver_gastos_fijos_actuales`.
- **Block 3 — Gold Layer (10 Multi-Tenant Delta Tables)**:
  1. `gold_promedio_diario_dia_semana`: Average daily sales, diners, and orders by weekday per tenant.
  2. `gold_distribucion_horaria_comensales`: Hourly diner traffic and average revenue per weekday plus `TODOS` per tenant.
  3. `gold_promedio_ventas_periodo`: Weekly (`SEMANAL`) and monthly (`MENSUAL`) sales trends per tenant.
  4. `gold_productos_mas_vendidos`: All-time base-product ranking by units, kilograms, revenue, and share per tenant.
  5. `gold_productos_por_periodo`: Period-scoped (`DIA`, `SEMANA`, `MES`, `ANIO`) product demand and kilograms per tenant.
  6. `gold_resumen_consulta_tiempo`: Multi-granularity KPI lookup (`DIA`, `SEMANA`, `MES`, `ANIO`) per tenant.
  7. `gold_contaduria_resumen_periodo`: Period-level daily expenses and supply investment totals per tenant.
  8. `gold_demanda_carnes_historico`: Meat cut request frequency, equivalent units, and estimated kilograms per tenant.
  9. `gold_demanda_refrescos_historico`: Soft-drink flavor demand and share per tenant.
  10. `gold_resumen_global_tenants`: Cross-stall and cross-business-type (`tipo_local`) executive summary.
- **Block 4 — Incremental Per-Tenant Gold Serving Export**:
  Exports `/Volumes/pos_lakehouse/core/gold/tenants/{tenant_id}/tablero_app.json` **only for tenants with new Bronze records** (or missing JSON files), mirroring `el_jarocho` to the legacy Gold path when present.

---

## Operational Web Client (`index.html`, `sw.js`, `pwa/`)

The compiled offline-first PWA consumes the Gold serving endpoints and edge state APIs for order capture, real-time floor concurrency, on-demand analytics charts, and three-tab fixed/variable expense accounting (`Gastos del Día`, `Gastos Fijos`, `Insumos`).
