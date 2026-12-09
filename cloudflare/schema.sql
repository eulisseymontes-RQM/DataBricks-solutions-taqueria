-- Cloudflare D1 (SQLite) schema for Multi-Tenant Food Stall POS
-- Defines tables and indexes only (no hardcoded credentials or activation codes).
-- Use seed.example.sql as a template for local/private seed inserts.

CREATE TABLE IF NOT EXISTS tenants (
  tenant_id TEXT PRIMARY KEY,
  nombre TEXT NOT NULL,
  tipo_local TEXT NOT NULL DEFAULT 'taqueria',
  activo INTEGER NOT NULL DEFAULT 1,
  max_dispositivos INTEGER NOT NULL DEFAULT 3,
  admin_pin TEXT NOT NULL DEFAULT 'CHANGE_ME',
  config_version INTEGER NOT NULL DEFAULT 1,
  config_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS activation_codes (
  code TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  max_uses INTEGER NOT NULL DEFAULT 3,
  active INTEGER NOT NULL DEFAULT 1,
  expires_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
);

CREATE TABLE IF NOT EXISTS devices (
  device_token TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  device_alias TEXT NOT NULL,
  activation_code TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  last_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id),
  UNIQUE (tenant_id, device_id)
);

CREATE TABLE IF NOT EXISTS active_tables (
  tenant_id TEXT NOT NULL,
  mesa_id TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'libre',
  comensales INTEGER NOT NULL DEFAULT 1,
  items_json TEXT NOT NULL DEFAULT '{}',
  fecha_apertura TEXT,
  hora_apertura_corta TEXT,
  updated_by_device_id TEXT,
  updated_by_alias TEXT,
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (tenant_id, mesa_id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
);

CREATE INDEX IF NOT EXISTS idx_devices_tenant_active ON devices(tenant_id, active);
CREATE INDEX IF NOT EXISTS idx_codes_tenant_active ON activation_codes(tenant_id, active);

-- Ephemeral real-time operational closeout tables (pruned after Databricks ingestion)
CREATE TABLE IF NOT EXISTS daily_orders (
  tenant_id TEXT NOT NULL,
  orden_id TEXT NOT NULL,
  fecha_operativa TEXT NOT NULL,
  order_json TEXT NOT NULL,
  origin_device_id TEXT NOT NULL,
  origin_device_alias TEXT NOT NULL DEFAULT 'Terminal',
  databricks_synced INTEGER NOT NULL DEFAULT 0,
  deleted INTEGER NOT NULL DEFAULT 0,
  deleted_by_device_id TEXT,
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (tenant_id, orden_id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
);

CREATE TABLE IF NOT EXISTS daily_expenses (
  tenant_id TEXT NOT NULL,
  gasto_id TEXT NOT NULL,
  fecha_operativa TEXT NOT NULL,
  concepto TEXT NOT NULL,
  concepto_norm TEXT NOT NULL,
  monto REAL NOT NULL,
  creado_en TEXT NOT NULL,
  origin_device_id TEXT NOT NULL,
  origin_device_alias TEXT NOT NULL DEFAULT 'Terminal',
  databricks_synced INTEGER NOT NULL DEFAULT 0,
  deleted INTEGER NOT NULL DEFAULT 0,
  deleted_by_device_id TEXT,
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (tenant_id, gasto_id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
);

CREATE INDEX IF NOT EXISTS idx_daily_orders_tenant_fecha ON daily_orders(tenant_id, fecha_operativa, deleted);
CREATE INDEX IF NOT EXISTS idx_daily_expenses_tenant_fecha ON daily_expenses(tenant_id, fecha_operativa, deleted);
CREATE INDEX IF NOT EXISTS idx_daily_expenses_dedupe ON daily_expenses(tenant_id, fecha_operativa, deleted, concepto_norm);
