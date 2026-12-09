// Cloudflare Worker v2: Multi-tenant authentication, activation-key device capping,
// remote stall configuration via D1, and Databricks Unity Catalog Volumes proxy.

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Super-Admin-Key"
};

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS_HEADERS, "Content-Type": "application/json" }
  });
}

function parseConfigJson(raw) {
  try {
    return typeof raw === "string" ? JSON.parse(raw) : (raw || {});
  } catch (_) {
    return {};
  }
}

function generateDeviceToken() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

function sanitizeFileSegment(val, fallback = "item") {
  const clean = String(val || "").replace(/[^a-zA-Z0-9_.-]/g, "_");
  return clean || fallback;
}

// Authenticates device Bearer token against Cloudflare D1 and throttles last_seen_at writes
async function autenticarDispositivo(request, env) {
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!token) return null;

  const row = await env.DB.prepare(`
    SELECT
      d.device_token,
      d.device_id,
      d.device_alias,
      d.active AS device_active,
      d.last_seen_at,
      t.tenant_id,
      t.nombre AS tenant_nombre,
      t.tipo_local,
      t.activo AS tenant_active,
      t.max_dispositivos,
      t.admin_pin,
      t.config_version,
      t.config_json
    FROM devices d
    JOIN tenants t ON d.tenant_id = t.tenant_id
    WHERE d.device_token = ?
    LIMIT 1
  `).bind(token).first();

  if (!row || Number(row.device_active) !== 1 || Number(row.tenant_active) !== 1) {
    return null;
  }

  // Throttle D1 write operations: refresh last_seen_at at most once every 5 minutes per device
  const lastSeenMs = row.last_seen_at ? Date.parse(row.last_seen_at + (row.last_seen_at.endsWith("Z") ? "" : "Z")) : 0;
  if (!lastSeenMs || (Date.now() - lastSeenMs) > 300000) {
    await env.DB.prepare("UPDATE devices SET last_seen_at = datetime('now') WHERE device_token = ?")
      .bind(token)
      .run();
  }

  return {
    device_token: row.device_token,
    device_id: row.device_id,
    device_alias: row.device_alias,
    tenant_id: row.tenant_id,
    tenant_nombre: row.tenant_nombre,
    tipo_local: row.tipo_local,
    max_dispositivos: Number(row.max_dispositivos) || 3,
    admin_pin: row.admin_pin,
    config_version: Number(row.config_version) || 1,
    config: parseConfigJson(row.config_json)
  };
}

function autenticarSuperAdmin(request, env) {
  const key = request.headers.get("X-Super-Admin-Key") || "";
  return Boolean(env.SUPER_ADMIN_KEY) && key === env.SUPER_ADMIN_KEY;
}

async function handleActivateDevice(payload, env) {
  const code = String(payload.code || "").trim().toUpperCase();
  const deviceId = String(payload.device_id || "").trim();
  const deviceAlias = String(payload.device_alias || "Terminal").trim().slice(0, 60);

  if (!code || !deviceId) {
    return jsonResponse({ ok: false, error: "Código de activación y device_id son obligatorios." }, 400);
  }

  const codeRow = await env.DB.prepare(`
    SELECT c.code, c.tenant_id, c.max_uses, c.active AS code_active, c.expires_at,
           t.nombre, t.tipo_local, t.activo AS tenant_active, t.max_dispositivos, t.config_version, t.config_json
    FROM activation_codes c
    JOIN tenants t ON c.tenant_id = t.tenant_id
    WHERE UPPER(c.code) = ?
    LIMIT 1
  `).bind(code).first();

  if (!codeRow || Number(codeRow.code_active) !== 1 || Number(codeRow.tenant_active) !== 1) {
    return jsonResponse({ ok: false, error: "Código de activación inválido o local inactivo." }, 403);
  }

  if (codeRow.expires_at && Date.parse(codeRow.expires_at) < Date.now()) {
    return jsonResponse({ ok: false, error: "Este código de activación ha expirado." }, 403);
  }

  const existingDevice = await env.DB.prepare(`
    SELECT device_token, active FROM devices WHERE tenant_id = ? AND device_id = ? LIMIT 1
  `).bind(codeRow.tenant_id, deviceId).first();

  const activeDevicesRes = await env.DB.prepare(`
    SELECT COUNT(*) AS cnt FROM devices WHERE tenant_id = ? AND active = 1
  `).bind(codeRow.tenant_id).first();
  const activeCount = Number(activeDevicesRes?.cnt || 0);
  const maxDevices = Number(codeRow.max_dispositivos) || 3;

  // Enforce per-tenant active device cap unless this exact device_id is already active
  const alreadyActive = existingDevice && Number(existingDevice.active) === 1;
  if (!alreadyActive && activeCount >= maxDevices) {
    return jsonResponse({
      ok: false,
      error: `Límite alcanzado: este local solo permite ${maxDevices} dispositivos activos.`
    }, 403);
  }

  // Enforce max_uses cap on the activation code itself
  if (!existingDevice) {
    const codeUsesRes = await env.DB.prepare(`
      SELECT COUNT(*) AS cnt FROM devices WHERE activation_code = ?
    `).bind(codeRow.code).first();
    if (Number(codeUsesRes?.cnt || 0) >= Number(codeRow.max_uses || 3)) {
      return jsonResponse({ ok: false, error: "Este código alcanzó su límite máximo de usos." }, 403);
    }
  }

  const newToken = generateDeviceToken();
  if (existingDevice) {
    await env.DB.prepare(`
      UPDATE devices
      SET device_token = ?, device_alias = ?, activation_code = ?, active = 1, last_seen_at = datetime('now')
      WHERE tenant_id = ? AND device_id = ?
    `).bind(newToken, deviceAlias, codeRow.code, codeRow.tenant_id, deviceId).run();
  } else {
    await env.DB.prepare(`
      INSERT INTO devices (device_token, tenant_id, device_id, device_alias, activation_code, active)
      VALUES (?, ?, ?, ?, ?, 1)
    `).bind(newToken, codeRow.tenant_id, deviceId, deviceAlias, codeRow.code).run();
  }

  return jsonResponse({
    ok: true,
    device_token: newToken,
    tenant: {
      tenant_id: codeRow.tenant_id,
      nombre: codeRow.nombre,
      tipo_local: codeRow.tipo_local,
      max_dispositivos: maxDevices
    },
    config_version: Number(codeRow.config_version) || 1,
    config: parseConfigJson(codeRow.config_json)
  });
}

async function fetchDatabricksGoldJson(env, tenantId) {
  const host = env.DATABRICKS_HOST.replace(/\/$/, "");
  const baseVolume = (env.DATABRICKS_BASE_VOLUME || "/Volumes/pos_lakehouse/core").replace(/\/$/, "");
  const primaryUrl = `${host}/api/2.0/fs/files${baseVolume}/gold/tenants/${encodeURIComponent(tenantId)}/tablero_app.json`;

  let resDbx = await fetch(primaryUrl, {
    method: "GET",
    headers: { "Authorization": `Bearer ${env.DATABRICKS_TOKEN}` }
  });

  // Seamless fallback to legacy El Jarocho Gold path during Databricks migration
  if (!resDbx.ok && tenantId === "el_jarocho") {
    const legacyUrl = `${host}/api/2.0/fs/files/Volumes/jarocho/jarochotacos/gold/tablero_app.json`;
    resDbx = await fetch(legacyUrl, {
      method: "GET",
      headers: { "Authorization": `Bearer ${env.DATABRICKS_TOKEN}` }
    });
  }

  if (!resDbx.ok) {
    throw new Error(`No existe tablero_app.json aún para el local '${tenantId}'.`);
  }
  return await resDbx.json();
}

async function writeDatabricksVolumeJson(env, subFolder, tenantId, fileName, payload) {
  const host = env.DATABRICKS_HOST.replace(/\/$/, "");
  const baseVolume = (env.DATABRICKS_BASE_VOLUME || "/Volumes/pos_lakehouse/core").replace(/\/$/, "");
  const safeTenant = sanitizeFileSegment(tenantId, "default");
  const safeFile = sanitizeFileSegment(fileName, `event_${Date.now()}.json`);
  const urlEscritura = `${host}/api/2.0/fs/files${baseVolume}/${subFolder}/${safeTenant}/${safeFile}`;

  const resDbx = await fetch(urlEscritura, {
    method: "PUT",
    headers: {
      "Authorization": `Bearer ${env.DATABRICKS_TOKEN}`,
      "Content-Type": "application/octet-stream"
    },
    body: JSON.stringify(payload, null, 2)
  });

  if (!resDbx.ok) {
    throw new Error(await resDbx.text());
  }
  return safeFile;
}

async function handleSuperAdminAction(payload, env) {
  const action = payload.action;

  if (action === "superadmin_list_tenants") {
    const tenantsRes = await env.DB.prepare(`
      SELECT tenant_id, nombre, tipo_local, activo, max_dispositivos, admin_pin, config_version, config_json, updated_at
      FROM tenants
      ORDER BY nombre ASC
    `).all();
    const devicesRes = await env.DB.prepare(`
      SELECT tenant_id, device_id, device_alias, activation_code, active, last_seen_at, created_at
      FROM devices
      ORDER BY created_at DESC
    `).all();
    const codesRes = await env.DB.prepare(`
      SELECT code, tenant_id, max_uses, active, expires_at, created_at
      FROM activation_codes
      ORDER BY created_at DESC
    `).all();

    const tenants = (tenantsRes.results || []).map(t => ({
      ...t,
      activo: Number(t.activo) === 1,
      max_dispositivos: Number(t.max_dispositivos) || 3,
      config_version: Number(t.config_version) || 1,
      config: parseConfigJson(t.config_json),
      devices: (devicesRes.results || []).filter(d => d.tenant_id === t.tenant_id),
      codes: (codesRes.results || []).filter(c => c.tenant_id === t.tenant_id)
    }));

    return jsonResponse({ ok: true, tenants });
  }

  if (action === "superadmin_upsert_tenant") {
    const tenantId = sanitizeFileSegment(String(payload.tenant_id || "").trim().toLowerCase(), "");
    const nombre = String(payload.nombre || "").trim();
    const tipoLocal = sanitizeFileSegment(String(payload.tipo_local || "taqueria").trim().toLowerCase(), "taqueria");
    const maxDispositivos = Math.min(25, Math.max(1, Number(payload.max_dispositivos) || 3));
    const adminPin = String(payload.admin_pin || "1234").trim();
    const activo = payload.activo === false ? 0 : 1;
    const configObj = payload.config || {};

    if (!tenantId || !nombre) {
      return jsonResponse({ ok: false, error: "tenant_id y nombre son obligatorios." }, 400);
    }

    const existing = await env.DB.prepare("SELECT config_version FROM tenants WHERE tenant_id = ?").bind(tenantId).first();
    const nextVersion = existing ? (Number(existing.config_version || 1) + 1) : 1;

    await env.DB.prepare(`
      INSERT INTO tenants (tenant_id, nombre, tipo_local, activo, max_dispositivos, admin_pin, config_version, config_json, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
      ON CONFLICT(tenant_id) DO UPDATE SET
        nombre = excluded.nombre,
        tipo_local = excluded.tipo_local,
        activo = excluded.activo,
        max_dispositivos = excluded.max_dispositivos,
        admin_pin = excluded.admin_pin,
        config_version = excluded.config_version,
        config_json = excluded.config_json,
        updated_at = datetime('now')
    `).bind(
      tenantId, nombre, tipoLocal, activo, maxDispositivos, adminPin, nextVersion, JSON.stringify(configObj)
    ).run();

    return jsonResponse({ ok: true, tenant_id: tenantId, config_version: nextVersion });
  }

  if (action === "superadmin_create_code") {
    const tenantId = String(payload.tenant_id || "").trim();
    const maxUses = Math.min(50, Math.max(1, Number(payload.max_uses) || 3));
    const customCode = String(payload.code || "").trim().toUpperCase();
    const generated = customCode || `${tenantId.slice(0, 4).toUpperCase()}-${Math.random().toString(36).slice(2, 6).toUpperCase()}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`;

    await env.DB.prepare(`
      INSERT INTO activation_codes (code, tenant_id, max_uses, active, expires_at)
      VALUES (?, ?, ?, 1, ?)
    `).bind(generated, tenantId, maxUses, payload.expires_at || null).run();

    return jsonResponse({ ok: true, code: generated });
  }

  if (action === "superadmin_revoke_device") {
    const tenantId = String(payload.tenant_id || "").trim();
    const deviceId = String(payload.device_id || "").trim();
    await env.DB.prepare("UPDATE devices SET active = 0 WHERE tenant_id = ? AND device_id = ?")
      .bind(tenantId, deviceId)
      .run();
    return jsonResponse({ ok: true });
  }

  if (action === "superadmin_toggle_code") {
    const code = String(payload.code || "").trim().toUpperCase();
    const active = payload.active ? 1 : 0;
    await env.DB.prepare("UPDATE activation_codes SET active = ? WHERE UPPER(code) = ?")
      .bind(active, code)
      .run();
    return jsonResponse({ ok: true });
  }

  return jsonResponse({ ok: false, error: "Acción de Super-Admin no soportada." }, 400);
}

function formatTableRow(row) {
  if (!row) return null;
  let items = {};
  try { items = JSON.parse(row.items_json || "{}"); } catch (_) {}
  return {
    mesa_id: row.mesa_id,
    version: Number(row.version) || 0,
    status: row.status || "libre",
    comensales: Number(row.comensales) || 1,
    items,
    fecha_apertura: row.fecha_apertura || null,
    hora_apertura_corta: row.hora_apertura_corta || null,
    updated_by_device_id: row.updated_by_device_id || null,
    updated_by_alias: row.updated_by_alias || null,
    updated_at: row.updated_at || null
  };
}

async function handleGetTables(auth, env) {
  const res = await env.DB.prepare(`
    SELECT mesa_id, version, status, comensales, items_json, fecha_apertura, hora_apertura_corta,
           updated_by_device_id, updated_by_alias, updated_at
    FROM active_tables
    WHERE tenant_id = ?
  `).bind(auth.tenant_id).all();
  const tables = (res.results || []).map(formatTableRow);
  return jsonResponse({ ok: true, tables });
}

async function handleSyncTableState(payload, auth, env) {
  const mesaId = String(payload.mesa_id || "").trim();
  if (!mesaId) return jsonResponse({ ok: false, error: "mesa_id es obligatorio." }, 400);

  const expectedVersion = Number(payload.expected_version ?? 0);
  const itemsObj = payload.items && typeof payload.items === "object" ? payload.items : {};
  const hasItems = Object.keys(itemsObj).length > 0;
  const status = hasItems ? "ocupada" : (payload.status || "libre");
  const comensales = Math.max(1, Number(payload.comensales) || 1);
  const itemsJson = JSON.stringify(itemsObj);
  const fechaApertura = hasItems ? (payload.fecha_apertura || null) : null;
  const horaApertura = hasItems ? (payload.hora_apertura_corta || null) : null;

  const current = await env.DB.prepare(`
    SELECT mesa_id, version, status, comensales, items_json, fecha_apertura, hora_apertura_corta,
           updated_by_device_id, updated_by_alias, updated_at
    FROM active_tables
    WHERE tenant_id = ? AND mesa_id = ?
    LIMIT 1
  `).bind(auth.tenant_id, mesaId).first();

  if (!current) {
    if (expectedVersion !== 0) {
      return jsonResponse({
        ok: false,
        conflict: true,
        error: "La mesa fue reiniciada en otro dispositivo.",
        server_table: {
          mesa_id: mesaId, version: 0, status: "libre", comensales: 1, items: {},
          fecha_apertura: null, hora_apertura_corta: null, updated_by_device_id: null, updated_by_alias: null
        }
      }, 409);
    }

    try {
      await env.DB.prepare(`
        INSERT INTO active_tables (
          tenant_id, mesa_id, version, status, comensales, items_json,
          fecha_apertura, hora_apertura_corta, updated_by_device_id, updated_by_alias, updated_at
        ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
      `).bind(
        auth.tenant_id, mesaId, status, comensales, itemsJson,
        fechaApertura, horaApertura, auth.device_id, auth.device_alias
      ).run();

      const inserted = await env.DB.prepare(`
        SELECT mesa_id, version, status, comensales, items_json, fecha_apertura, hora_apertura_corta,
               updated_by_device_id, updated_by_alias, updated_at
        FROM active_tables WHERE tenant_id = ? AND mesa_id = ? LIMIT 1
      `).bind(auth.tenant_id, mesaId).first();
      return jsonResponse({ ok: true, table: formatTableRow(inserted) });
    } catch (_) {
      const raced = await env.DB.prepare(`
        SELECT mesa_id, version, status, comensales, items_json, fecha_apertura, hora_apertura_corta,
               updated_by_device_id, updated_by_alias, updated_at
        FROM active_tables WHERE tenant_id = ? AND mesa_id = ? LIMIT 1
      `).bind(auth.tenant_id, mesaId).first();
      return jsonResponse({
        ok: false,
        conflict: true,
        error: `Conflicto: ${raced?.updated_by_alias || "otro dispositivo"} modificó ${mesaId}.`,
        server_table: formatTableRow(raced)
      }, 409);
    }
  }

  // Atomic optimistic concurrency update: succeeds only if version matches expectedVersion
  const upd = await env.DB.prepare(`
    UPDATE active_tables
    SET version = version + 1,
        status = ?,
        comensales = ?,
        items_json = ?,
        fecha_apertura = ?,
        hora_apertura_corta = ?,
        updated_by_device_id = ?,
        updated_by_alias = ?,
        updated_at = datetime('now')
    WHERE tenant_id = ? AND mesa_id = ? AND version = ?
  `).bind(
    status, comensales, itemsJson, fechaApertura, horaApertura,
    auth.device_id, auth.device_alias, auth.tenant_id, mesaId, expectedVersion
  ).run();

  if (!upd?.meta?.changes) {
    const latest = await env.DB.prepare(`
      SELECT mesa_id, version, status, comensales, items_json, fecha_apertura, hora_apertura_corta,
             updated_by_device_id, updated_by_alias, updated_at
      FROM active_tables WHERE tenant_id = ? AND mesa_id = ? LIMIT 1
    `).bind(auth.tenant_id, mesaId).first();
    return jsonResponse({
      ok: false,
      conflict: true,
      error: `Conflicto: ${latest?.updated_by_alias || "otro dispositivo"} actualizó ${mesaId}.`,
      server_table: formatTableRow(latest)
    }, 409);
  }

  const updated = await env.DB.prepare(`
    SELECT mesa_id, version, status, comensales, items_json, fecha_apertura, hora_apertura_corta,
           updated_by_device_id, updated_by_alias, updated_at
    FROM active_tables WHERE tenant_id = ? AND mesa_id = ? LIMIT 1
  `).bind(auth.tenant_id, mesaId).first();
  return jsonResponse({ ok: true, table: formatTableRow(updated) });
}

async function handleCloseTableState(payload, auth, env) {
  const mesaId = String(payload.mesa_id || "").trim();
  if (!mesaId) return jsonResponse({ ok: false, error: "mesa_id es obligatorio." }, 400);
  const expectedVersion = Number(payload.expected_version ?? 0);

  const current = await env.DB.prepare(`
    SELECT mesa_id, version, status, comensales, items_json, fecha_apertura, hora_apertura_corta,
           updated_by_device_id, updated_by_alias, updated_at
    FROM active_tables WHERE tenant_id = ? AND mesa_id = ? LIMIT 1
  `).bind(auth.tenant_id, mesaId).first();

  if (!current) {
    await env.DB.prepare(`
      INSERT INTO active_tables (
        tenant_id, mesa_id, version, status, comensales, items_json,
        fecha_apertura, hora_apertura_corta, updated_by_device_id, updated_by_alias, updated_at
      ) VALUES (?, ?, 1, 'libre', 1, '{}', NULL, NULL, ?, ?, datetime('now'))
    `).bind(auth.tenant_id, mesaId, auth.device_id, auth.device_alias).run();
    return jsonResponse({
      ok: true,
      table: {
        mesa_id: mesaId, version: 1, status: "libre", comensales: 1, items: {},
        fecha_apertura: null, hora_apertura_corta: null,
        updated_by_device_id: auth.device_id, updated_by_alias: auth.device_alias
      }
    });
  }

  if (current.status === "ocupada" && Number(current.version) !== expectedVersion) {
    return jsonResponse({
      ok: false,
      conflict: true,
      error: `${current.updated_by_alias || "Otro dispositivo"} modificó ${mesaId} antes de cerrar. Revisa la cuenta actualizada.`,
      server_table: formatTableRow(current)
    }, 409);
  }

  const upd = await env.DB.prepare(`
    UPDATE active_tables
    SET version = version + 1,
        status = 'libre',
        comensales = 1,
        items_json = '{}',
        fecha_apertura = NULL,
        hora_apertura_corta = NULL,
        updated_by_device_id = ?,
        updated_by_alias = ?,
        updated_at = datetime('now')
    WHERE tenant_id = ? AND mesa_id = ? AND version = ?
  `).bind(auth.device_id, auth.device_alias, auth.tenant_id, mesaId, Number(current.version)).run();

  if (!upd?.meta?.changes) {
    const latest = await env.DB.prepare(`
      SELECT mesa_id, version, status, comensales, items_json, fecha_apertura, hora_apertura_corta,
             updated_by_device_id, updated_by_alias, updated_at
      FROM active_tables WHERE tenant_id = ? AND mesa_id = ? LIMIT 1
    `).bind(auth.tenant_id, mesaId).first();
    return jsonResponse({
      ok: false,
      conflict: true,
      error: `Conflicto al liberar ${mesaId}.`,
      server_table: formatTableRow(latest)
    }, 409);
  }

  const updated = await env.DB.prepare(`
    SELECT mesa_id, version, status, comensales, items_json, fecha_apertura, hora_apertura_corta,
           updated_by_device_id, updated_by_alias, updated_at
    FROM active_tables WHERE tenant_id = ? AND mesa_id = ? LIMIT 1
  `).bind(auth.tenant_id, mesaId).first();
  return jsonResponse({ ok: true, table: formatTableRow(updated) });
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: CORS_HEADERS });
    }

    const url = new URL(request.url);

    // Authenticated GET requests: remote config or Databricks Gold analytics JSON
    if (request.method === "GET") {
      const auth = await autenticarDispositivo(request, env);
      if (!auth) {
        return jsonResponse({ ok: false, error: "Dispositivo no activado o token revocado." }, 401);
      }

      const resource = url.searchParams.get("resource") || "dashboard";
      if (resource === "tables") {
        return await handleGetTables(auth, env);
      }
      if (resource === "config") {
        return jsonResponse({
          ok: true,
          tenant: {
            tenant_id: auth.tenant_id,
            nombre: auth.tenant_nombre,
            tipo_local: auth.tipo_local,
            max_dispositivos: auth.max_dispositivos
          },
          config_version: auth.config_version,
          config: auth.config
        });
      }

      try {
        const data = await fetchDatabricksGoldJson(env, auth.tenant_id);
        return jsonResponse({
          ...data,
          tenant_id: auth.tenant_id,
          config_version: auth.config_version
        });
      } catch (err) {
        return jsonResponse({ error: err.message, config_version: auth.config_version }, 404);
      }
    }

    // POST requests: activation (public), Super-Admin operations, or device-authenticated POS/Accounting sync
    if (request.method === "POST") {
      try {
        const payload = await request.json();

        if (payload.action === "activate_device") {
          return await handleActivateDevice(payload, env);
        }

        if (typeof payload.action === "string" && payload.action.startsWith("superadmin_")) {
          if (!autenticarSuperAdmin(request, env)) {
            return jsonResponse({ ok: false, error: "Llave Super-Admin inválida." }, 403);
          }
          return await handleSuperAdminAction(payload, env);
        }

        const auth = await autenticarDispositivo(request, env);
        if (!auth) {
          return jsonResponse({ ok: false, error: "Dispositivo no activado o token revocado." }, 401);
        }

        if (payload.action === "verify_admin") {
          const pwd = String(payload.password || "");
          if (Boolean(env.SUPER_ADMIN_KEY) && pwd === env.SUPER_ADMIN_KEY) {
            return jsonResponse({ ok: true, role: "superadmin", super_admin_key: env.SUPER_ADMIN_KEY });
          }
          if (Boolean(auth.admin_pin) && pwd === auth.admin_pin) {
            return jsonResponse({ ok: true, role: "local_admin" });
          }
          return jsonResponse({ ok: false, error: "Contraseña o PIN incorrecto." }, 401);
        }

        if (payload.action === "sync_table_state") {
          return await handleSyncTableState(payload, auth, env);
        }

        if (payload.action === "close_table_state") {
          return await handleCloseTableState(payload, auth, env);
        }

        // Stamp authoritative tenant metadata server-side before forwarding to Databricks Volumes
        if (payload.action === "save_accounting") {
          const stamped = {
            ...payload,
            tenant_id: auth.tenant_id,
            tipo_local: auth.tipo_local
          };
          const fileName = `${payload.event_id || "cont_" + Date.now()}.json`;
          const written = await writeDatabricksVolumeJson(env, "raw_contaduria", auth.tenant_id, fileName, stamped);
          return jsonResponse({ ok: true, file: written, tenant_id: auth.tenant_id });
        }

        const stampedCloseout = {
          ...payload,
          tenant_id: auth.tenant_id,
          tipo_local: auth.tipo_local
        };
        const fileName = `${payload.batch_id || "cierre_" + Date.now()}.json`;
        const written = await writeDatabricksVolumeJson(env, "raw_cierres", auth.tenant_id, fileName, stampedCloseout);
        return jsonResponse({ ok: true, file: written, tenant_id: auth.tenant_id });
      } catch (err) {
        return jsonResponse({ ok: false, error: err.message }, 500);
      }
    }

    return jsonResponse({ ok: false, error: "Método no permitido." }, 405);
  }
};
