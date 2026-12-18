# Cloudflare Multi-Tenant Gateway (Worker + D1)

This directory contains the serverless edge gateway that powers product activation, device capping, remote stall configuration, real-time active table synchronization, and Databricks Unity Catalog Volumes ingestion on the **Cloudflare Free tier**.

## Files
- `schema.sql`: Cloudflare D1 (SQLite) DDL for `tenants`, `activation_codes`, `devices`, `active_tables`, `daily_orders`, and `daily_expenses` (no credentials or seed values).
- `seed.example.sql`: Template seed for `el_jarocho` with placeholders for your local admin PIN and initial activation code (copy to a git-ignored `seed.local.sql` before customizing).
- `worker.js`: Self-contained ES Module Cloudflare Worker (deployable directly via the Cloudflare Web Dashboard or Wrangler CLI).
- `wrangler.example.toml`: Optional Wrangler CLI template (copy to git-ignored `wrangler.toml` if using the CLI).

## Free-Tier Capacity Strategy
- **Workers**: 100,000 requests/day. Foreground-only adaptive polling (10s interval limited to whichever operational tab is active—`Mesas` or `Cierre Hoy`) keeps 10 stalls x 3 devices safely under quota. Zero-token Super-Admin operations (`superadmin_*`) authenticate directly via `X-Super-Admin-Key` without consuming stall device slots.
- **D1 SQLite**: 5,000,000 rows read/day and 100,000 rows written/day. Device `last_seen_at` updates are throttled to once every 5 minutes per terminal, and synced `daily_orders` / `daily_expenses` older than 2 days are lazily pruned after Databricks ingestion.

## Deployment Steps (Cloudflare Web Dashboard)
1. Create a D1 database in Cloudflare (`pos_multitenant_db`), open its **Console**, execute `schema.sql`, and then run `seed.example.sql` after replacing `REPLACE_WITH_LOCAL_ADMIN_PIN` and `REPLACE_WITH_ACTIVATION_CODE`.
2. Create/edit your Worker, paste `worker.js`, and click **Deploy**.
3. Under **Settings -> Bindings**, add a **D1 database** binding named `DB` pointing to `pos_multitenant_db`.
4. Under **Settings -> Variables and Secrets**, add:
   - `DATABRICKS_HOST` (**Secret**): Workspace URL (e.g., `https://adb-xxxx.azuredatabricks.net`)
   - `DATABRICKS_TOKEN` (**Secret**): Databricks PAT or Service Principal token with Volume read/write permissions
   - `SUPER_ADMIN_KEY` (**Secret**): Master password for creating stalls, activation codes, and pushing remote catalog updates
   - `DATABRICKS_BASE_VOLUME` (**Text**, optional): Defaults to `/Volumes/pos_lakehouse/core`
5. In the POS app, tap **Activar Local**, enter the Worker URL, your initial activation code, and terminal name.
