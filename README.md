# Multi-Tenant Food Stall POS & Databricks Medallion Lakehouse

## Motivation & Vision

I am an Actuarial Science student specializing in Data Science—focused on mathematical statistics, data analysis, and feature engineering. Rather than filling my GitHub portfolio with isolated toy datasets, I wanted to build a real-world data system from raw operational capture all the way to analytical business intelligence and financial control.

What started as a custom system for my uncle's taqueria (**Carnitas El Jarocho**) has evolved into a **multi-tenant food-stall platform** where each stall operates as an isolated instance (`tenant_id`, `tipo_local`) backed by **Cloudflare Workers + D1** at the edge and a unified **Databricks Medallion Lakehouse** (`Bronze -> Silver -> Gold`) in Unity Catalog (`pos_lakehouse.core`):

- **Multi-Tenant Access Control & Remote Configuration**: Every terminal must activate with a stall-specific product activation code capped by active device slots (e.g., max 3 terminals per stall). Remote catalogs, prices, customization options, and floor layouts are stored in Cloudflare D1 and pushed live to activated devices via a two-tier Admin/Super-Admin console.
- **Real-Time Edge Table Concurrency**: Open dining tables and takeout slots synchronize directly through Cloudflare D1 using foreground adaptive polling and atomic optimistic `version` locking—preventing two devices from overwriting each other or opening the same table twice while bypassing Databricks compute latency for live floor operations.
- **Resilient Event-Driven Ingestion**: Closed orders, cancellations, and accounting events flow through a persistent IndexedDB outbox with exponential backoff and lifecycle hooks (`online`, `visibilitychange`, `pagehide`), landing as tenant-isolated JSON documents in Unity Catalog Volumes.
- **Liquid-Clustered Medallion Lakehouse & Lossless Backfill**: All historical JSON archives from `/Volumes/jarocho/jarochotacos/*` are seamlessly backfilled read-only into `pos_lakehouse.core` (`tenant_id = 'el_jarocho'`), clustered by `(tenant_id, fecha_operativa)`, and materialized incrementally into per-tenant Gold serving files (`/Volumes/pos_lakehouse/core/gold/tenants/{tenant_id}/tablero_app.json`).

---

## Repository Structure (`develop` branch)

```text
DataBricks-solutions-taqueria/
├── .gitignore                            # Ignores local Wrangler config, secret files, and private SQL seeds
├── Pipeline_Medallion_El_Jarocho.ipynb   # Multi-tenant Databricks Medallion pipeline (Auto Loader, Delta Lake, Liquid Clustering)
├── cloudflare/
│   ├── schema.sql                        # Cloudflare D1 SQLite schema DDL (tables and indexes only)
│   ├── seed.example.sql                  # Placeholder seed template for initial tenant configuration
│   ├── worker.js                         # Edge gateway (device activation, Bearer auth, remote config, table locking, Databricks proxy)
│   ├── wrangler.example.toml             # Optional Wrangler CLI configuration template
│   └── README.md                         # Cloudflare D1 & Worker setup guide
├── index.html                            # Offline-first multi-tenant POS, Real-Time Floor Map, Analytics & Accounting PWA
├── sw.js                                 # Root-scoped Service Worker (same-origin GET cache, bypasses POST & API calls)
├── pwa/
│   ├── manifest.json                     # Web App Manifest for installable mobile PWA behavior
│   └── icon.png                          # Application launcher icon
└── README.md                             # Architecture and technical documentation
```

---

## System Data Flow

```mermaid
flowchart LR
    A["POS Web App (IndexedDB Outbox + Live Tables)"] -->|"Activation & Table State (D1 Atomic Lock)"| B["Cloudflare Worker + D1"]
    A -->|"Closeout & Accounting JSON (Bearer Auth)"| B
    B -->|"Land *.json per tenant_id"| C1["Unity Catalog Volume: raw_cierres/{tenant_id}"]
    B -->|"Land *.json per tenant_id"| C2["Unity Catalog Volume: raw_contaduria/{tenant_id}"]
    C0["Legacy El Jarocho Volumes (Read-Only Backfill)"] -->|"Auto Loader (tenant_id='el_jarocho')"| D1["Bronze: bronze_cierres_raw / bronze_contaduria_raw"]
    C1 -->|"Auto Loader (cloudFiles)"| D1
    C2 -->|"Auto Loader (cloudFiles)"| D1
    D1 -->|"PySpark / Spark SQL (Liquid Clustered)"| E["Silver: Deduplicated Multi-Tenant Facts"]
    E -->|"Aggregations & Cross-Stall Metrics"| F["Gold: 10 Multi-Tenant Delta Tables"]
    F -->|"Incremental Export"| G["Volume: gold/tenants/{tenant_id}/tablero_app.json"]
    G -->|"HTTPS GET (Authenticated)"| B
    B -->|"Analytics, Accounting & Remote Config"| A
```

---

## Detailed Breakdown of Repository Components

### 1. Databricks Medallion Pipeline (`Pipeline_Medallion_El_Jarocho.ipynb`)

The analytical lakehouse runs in Unity Catalog (`pos_lakehouse.core`) across four managed volumes (`raw_cierres`, `raw_contaduria`, `metadata`, `gold`):

- **Block 0 — Infrastructure & Controlled Replay**:
  Provisions `pos_lakehouse.core`, managed volumes, and checkpoints. Includes `MIGRAR_HISTORICO_JAROCHO = True` (read-only historical ingestion from legacy `/Volumes/jarocho/jarochotacos/*`) and `EJECUTAR_RESET_COMPLETO = False` (drops Delta tables and clears checkpoints without touching Volume files).
- **Block 1 — Multi-Tenant Bronze Layer (`bronze_cierres_raw`, `bronze_contaduria_raw`)**:
  Uses **Databricks Auto Loader (`cloudFiles`)** with `recursiveFileLookup=true`, explicit `StructType` schemas (supporting both legacy and modular 3-tab fixed expenses), Liquid Clustering `CLUSTER BY (tenant_id, ingestado_en_servidor)`, and per-run affected-tenant tracking.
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

### 2. Cloudflare Edge Gateway & D1 (`cloudflare/`)

Provides low-latency multi-tenant orchestration within the **Cloudflare Free Tier**:
- **Product Activation & Device Capping**: Validates activation codes against per-stall device caps (`max_dispositivos`, e.g. 3 terminals), issues device Bearer tokens, and throttles `last_seen_at` D1 writes to once every 5 minutes per terminal.
- **Two-Tier Admin Auth & Zero-Token Remote Console (V1.1)**: Separates Local Stall Admin (`admin_pin` for Contaduría) from Master Super-Admin (`SUPER_ADMIN_KEY`), which authenticates directly without consuming any stall device slot, isolates the UI to an exclusive `🌐 Remoto` workspace, and enables per-tenant remote closeout inspection/order override, active table release, Databricks Gold analytics charts, and full Salidas management (`Gastos del Día`, `Gastos Fijos`, `Insumos`).
- **Optimistic Real-Time Table & Closeout Sync**: Atomic SQL updates (`WHERE tenant_id = ? AND mesa_id = ? AND version = ?`) return `409 Conflict` with the authoritative server table whenever two terminals collide. Daily closeouts (`daily_orders`) and variable expenses (`daily_expenses`) synchronize in real time across stall terminals using primary-key idempotency, 120-second duplicate expense detection, tombstone deletions, and Worker-side Databricks deduplication so shared closeouts never create duplicate records.

### 3. Operational POS & PWA (`index.html`, `sw.js`, `pwa/`)

Offline-first mobile PWA (Tailwind CSS, Dexie.js/IndexedDB, Chart.js) featuring high-contrast inputs, collapsible on-demand chart accordions, default tap-to-customize product flows, modular 3-tab fixed expenses (`Rentas`, `Sueldos`, `Suscripciones`), live multi-device table and closeout indicators with duplicate expense protection, and an event-driven background sync outbox.
