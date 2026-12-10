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
    const tenantId = sanitizeFileSegment(String(payload.tenant_id || "").trim().toLowerCase(), "");
    const maxUses = Math.min(50, Math.max(1, Number(payload.max_uses) || 3));
    const customCode = String(payload.code || "").trim().toUpperCase();
    if (!tenantId) {
      return jsonResponse({ ok: false, error: "tenant_id es obligatorio." }, 400);
    }

    const parentTenant = await env.DB.prepare("SELECT tenant_id FROM tenants WHERE tenant_id = ? LIMIT 1")
      .bind(tenantId)
      .first();
    if (!parentTenant) {
      return jsonResponse({
        ok: false,
        error: `El local '${tenantId}' aún no existe en la base de datos. Guarda/publica el local antes de crear una clave.`
      }, 404);
    }

    const generated = customCode || `${tenantId.slice(0, 4).toUpperCase()}-${Math.random().toString(36).slice(2, 6).toUpperCase()}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`;
    const dupCode = await env.DB.prepare("SELECT code FROM activation_codes WHERE UPPER(code) = ? LIMIT 1")
      .bind(generated)
      .first();
    if (dupCode) {
      return jsonResponse({ ok: false, error: `La clave '${generated}' ya existe.` }, 409);
    }

    await env.DB.prepare(`
      INSERT INTO activation_codes (code, tenant_id, max_uses, active, expires_at)
      VALUES (?, ?, ?, 1, ?)
    `).bind(generated, tenantId, maxUses, payload.expires_at || null).run();

    return jsonResponse({ ok: true, code: generated, tenant_id: tenantId });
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

  // Remote per-tenant analytics, live closeout inspection/override, and accounting mutations (zero device tokens consumed)
  if (action === "superadmin_get_dashboard") {
    const tenant = await requireValidTenant(env, payload.tenant_id);
    if (!tenant) return jsonResponse({ ok: false, error: "Local no encontrado." }, 404);

    try {
      const data = await fetchDatabricksGoldJson(env, tenant.tenant_id);
      return jsonResponse({
        ok: true,
        tenant_id: tenant.tenant_id,
        has_gold: true,
        data
      });
    } catch (err) {
      return jsonResponse({
        ok: true,
        tenant_id: tenant.tenant_id,
        has_gold: false,
        data: null,
        warning: err.message
      });
    }
  }

  if (action === "superadmin_get_cierre") {
    const tenant = await requireValidTenant(env, payload.tenant_id);
    if (!tenant) return jsonResponse({ ok: false, error: "Local no encontrado." }, 404);

    const fechaParam = String(payload.fecha || "").trim();
    const fecha = /^\d{4}-\d{2}-\d{2}$/.test(fechaParam) ? fechaParam : getFallbackFechaCDMX();

    const [ordersRes, expensesRes, tablesRes] = await Promise.all([
      env.DB.prepare(`
        SELECT orden_id, fecha_operativa, order_json, origin_device_id, origin_device_alias,
               databricks_synced, deleted, updated_at
        FROM daily_orders
        WHERE tenant_id = ? AND fecha_operativa = ?
      `).bind(tenant.tenant_id, fecha).all(),
      env.DB.prepare(`
        SELECT gasto_id, fecha_operativa, concepto, monto, creado_en,
               origin_device_id, origin_device_alias, databricks_synced, deleted, updated_at
        FROM daily_expenses
        WHERE tenant_id = ? AND fecha_operativa = ?
      `).bind(tenant.tenant_id, fecha).all(),
      env.DB.prepare(`
        SELECT mesa_id, version, status, comensales, items_json, fecha_apertura, hora_apertura_corta,
               updated_by_device_id, updated_by_alias, updated_at
        FROM active_tables
        WHERE tenant_id = ?
      `).bind(tenant.tenant_id).all()
    ]);

    const orders = [];
    const deletedOrderIds = [];
    for (const r of (ordersRes.results || [])) {
      if (Number(r.deleted) === 1) deletedOrderIds.push(r.orden_id);
      else orders.push(formatDailyOrderRow(r));
    }

    const expenses = [];
    const deletedExpenseIds = [];
    for (const r of (expensesRes.results || [])) {
      if (Number(r.deleted) === 1) deletedExpenseIds.push(r.gasto_id);
      else expenses.push(formatDailyExpenseRow(r));
    }

    const tables = (tablesRes.results || []).map(formatTableRow);

    return jsonResponse({
      ok: true,
      tenant_id: tenant.tenant_id,
      fecha,
      orders,
      expenses,
      deleted_order_ids: deletedOrderIds,
      deleted_expense_ids: deletedExpenseIds,
      tables
    });
  }

  if (action === "superadmin_upsert_order") {
    const tenant = await requireValidTenant(env, payload.tenant_id);
    if (!tenant) return jsonResponse({ ok: false, error: "Local no encontrado." }, 404);

    const orderIn = payload.order;
    if (!orderIn || typeof orderIn !== "object") {
      return jsonResponse({ ok: false, error: "Objeto order es obligatorio." }, 400);
    }

    const isoNow = getFallbackIsoCDMX();
    const fechaOp = /^\d{4}-\d{2}-\d{2}$/.test(String(orderIn.fecha_operativa || "").trim())
      ? String(orderIn.fecha_operativa).trim()
      : getFallbackFechaCDMX();
    const ordenId = String(orderIn.orden_id || `ord_${Date.now()}_superadmin`).trim();
    const productos = Array.isArray(orderIn.productos) ? orderIn.productos : [];
    const totalNum = Number(orderIn.total);
    if (Number.isNaN(totalNum) || totalNum < 0) {
      return jsonResponse({ ok: false, error: "Total de orden inválido." }, 400);
    }

    const comensales = Math.max(1, Number(orderIn.comensales) || 1);
    const recibido = Number.isNaN(Number(orderIn.efectivo_recibido)) ? totalNum : Number(orderIn.efectivo_recibido);
    const cambio = Math.max(0, recibido - totalNum);
    const horaCierre = String(orderIn.hora_cierre_cdmx || isoNow.slice(11, 16)).trim();
    const horaApertura = String(orderIn.hora_apertura_cdmx || horaCierre).trim();
    const originId = String(orderIn.origin_device_id || "superadmin");
    const originAlias = String(orderIn.origin_device_alias || "Super-Admin").slice(0, 60);

    const cleanOrder = {
      ...orderIn,
      orden_id: ordenId,
      fecha_operativa: fechaOp,
      hora_apertura_cdmx: horaApertura,
      hora_cierre_cdmx: horaCierre,
      fecha_apertura: orderIn.fecha_apertura || `${fechaOp}T${horaApertura}:00-06:00`,
      fecha_cierre: orderIn.fecha_cierre || `${fechaOp}T${horaCierre}:00-06:00`,
      mesa: String(orderIn.mesa || "Mesa 1").trim(),
      comensales,
      total: totalNum,
      efectivo_recibido: recibido,
      cambio_entregado: cambio,
      productos,
      device_metadata: orderIn.device_metadata || { device_id: originId, device_alias: originAlias },
      origin_device_id: originId,
      origin_device_alias: originAlias,
      edited_by_superadmin: true
    };

    const batchId = `sa_ord_${fechaOp}_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`;
    const closeoutPayload = {
      tenant_id: tenant.tenant_id,
      tipo_local: tenant.tipo_local,
      batch_id: batchId,
      fecha_operativa_corte: fechaOp,
      enviado_en: isoNow,
      zona_horaria: "America/Mexico_City (UTC-06:00)",
      origen_dispositivo: { device_id: "superadmin", device_alias: "Super-Admin Remoto" },
      limpieza_registros: {
        ejecutar_borrado: false,
        ordenes_canceladas: [],
        detalle_cancelaciones: []
      },
      resumen_lote: {
        cantidad_ordenes_nuevas: 1,
        cantidad_ordenes_canceladas: 0,
        suma_total_pesos: totalNum,
        suma_comensales: comensales
      },
      ordenes: [cleanOrder]
    };

    const written = await writeDatabricksVolumeJson(env, "raw_cierres", tenant.tenant_id, `${batchId}.json`, closeoutPayload);

    await env.DB.prepare(`
      INSERT INTO daily_orders (
        tenant_id, orden_id, fecha_operativa, order_json,
        origin_device_id, origin_device_alias, databricks_synced, deleted, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 1, 0, datetime('now'))
      ON CONFLICT(tenant_id, orden_id) DO UPDATE SET
        order_json = excluded.order_json,
        fecha_operativa = excluded.fecha_operativa,
        databricks_synced = 1,
        deleted = 0,
        updated_at = datetime('now')
    `).bind(tenant.tenant_id, ordenId, fechaOp, JSON.stringify(cleanOrder), originId, originAlias).run();

    await pruneOldDailyRecords(env, tenant.tenant_id);
    return jsonResponse({ ok: true, orden_id: ordenId, order: cleanOrder, file: written });
  }

  if (action === "superadmin_delete_order") {
    const tenant = await requireValidTenant(env, payload.tenant_id);
    if (!tenant) return jsonResponse({ ok: false, error: "Local no encontrado." }, 404);

    const ordenId = String(payload.orden_id || "").trim();
    if (!ordenId) return jsonResponse({ ok: false, error: "orden_id es obligatorio." }, 400);

    const isoNow = getFallbackIsoCDMX();
    const fechaOp = /^\d{4}-\d{2}-\d{2}$/.test(String(payload.fecha_operativa || "").trim())
      ? String(payload.fecha_operativa).trim()
      : getFallbackFechaCDMX();
    const batchId = `sa_canc_${fechaOp}_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`;

    const cancelPayload = {
      tenant_id: tenant.tenant_id,
      tipo_local: tenant.tipo_local,
      batch_id: batchId,
      fecha_operativa_corte: fechaOp,
      enviado_en: isoNow,
      zona_horaria: "America/Mexico_City (UTC-06:00)",
      origen_dispositivo: { device_id: "superadmin", device_alias: "Super-Admin Remoto" },
      limpieza_registros: {
        ejecutar_borrado: true,
        ordenes_canceladas: [ordenId],
        detalle_cancelaciones: [{
          orden_id: ordenId,
          fecha_operativa: fechaOp,
          mesa: String(payload.mesa || "Remoto"),
          monto_cancelado: Number(payload.monto_cancelado) || 0,
          cancelado_en: isoNow
        }]
      },
      resumen_lote: {
        cantidad_ordenes_nuevas: 0,
        cantidad_ordenes_canceladas: 1,
        suma_total_pesos: 0,
        suma_comensales: 0
      },
      ordenes: []
    };

    const written = await writeDatabricksVolumeJson(env, "raw_cierres", tenant.tenant_id, `${batchId}.json`, cancelPayload);

    await env.DB.prepare(`
      INSERT INTO daily_orders (
        tenant_id, orden_id, fecha_operativa, order_json,
        origin_device_id, origin_device_alias, databricks_synced, deleted, deleted_by_device_id, updated_at
      ) VALUES (?, ?, ?, '{}', 'superadmin', 'Super-Admin', 1, 1, 'superadmin', datetime('now'))
      ON CONFLICT(tenant_id, orden_id) DO UPDATE SET
        deleted = 1,
        databricks_synced = 1,
        deleted_by_device_id = 'superadmin',
        updated_at = datetime('now')
    `).bind(tenant.tenant_id, ordenId, fechaOp).run();

    return jsonResponse({ ok: true, orden_id: ordenId, file: written });
  }

  if (action === "superadmin_upsert_expense") {
    const tenant = await requireValidTenant(env, payload.tenant_id);
    if (!tenant) return jsonResponse({ ok: false, error: "Local no encontrado." }, 404);

    const exp = payload.expense || {};
    const concepto = String(exp.concepto || "").trim();
    const conceptoNorm = normalizeConcept(concepto);
    const monto = Number(exp.monto);
    const fechaOp = /^\d{4}-\d{2}-\d{2}$/.test(String(exp.fecha_operativa || "").trim())
      ? String(exp.fecha_operativa).trim()
      : getFallbackFechaCDMX();

    if (!conceptoNorm || Number.isNaN(monto) || monto <= 0) {
      return jsonResponse({ ok: false, error: "Concepto y monto válidos son obligatorios." }, 400);
    }

    if (!payload.allow_duplicate) {
      const dup = await env.DB.prepare(`
        SELECT gasto_id, fecha_operativa, concepto, monto, creado_en,
               origin_device_id, origin_device_alias, databricks_synced, updated_at
        FROM daily_expenses
        WHERE tenant_id = ? AND fecha_operativa = ? AND deleted = 0
          AND concepto_norm = ? AND ABS(monto - ?) < 0.005
          AND updated_at >= datetime('now', '-120 seconds')
        ORDER BY updated_at DESC
        LIMIT 1
      `).bind(tenant.tenant_id, fechaOp, conceptoNorm, monto).first();

      if (dup) {
        return jsonResponse({
          ok: false,
          duplicate_warning: true,
          error: `Posible salida duplicada: "${dup.concepto}" ($${Number(dup.monto).toFixed(2)}) ya fue registrada por ${dup.origin_device_alias || "otro dispositivo"} hace menos de 2 minutos.`,
          existing_expense: formatDailyExpenseRow(dup)
        }, 409);
      }
    }

    const isoNow = getFallbackIsoCDMX();
    const gastoId = String(exp.gasto_id || `gasto_${Date.now()}_superadmin`).trim();
    const creadoEn = String(exp.creado_en || isoNow);
    const gastoObj = {
      gasto_id: gastoId,
      fecha_operativa: fechaOp,
      concepto,
      monto,
      creado_en: creadoEn,
      origin_device_id: "superadmin",
      origin_device_alias: "Super-Admin"
    };

    const eventId = `cont_gastos_dia_${fechaOp}_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`;
    const accPayload = {
      action: "save_accounting",
      tenant_id: tenant.tenant_id,
      tipo_local: tenant.tipo_local,
      event_id: eventId,
      tipo_evento: "GASTOS_DIA",
      fecha_operativa: fechaOp,
      enviado_en: isoNow,
      origen_dispositivo: { device_id: "superadmin", device_alias: "Super-Admin Remoto" },
      gastos_dia: [gastoObj],
      gastos_dia_eliminados: [],
      gastos_fijos: null,
      inversion_insumos: null
    };

    const written = await writeDatabricksVolumeJson(env, "raw_contaduria", tenant.tenant_id, `${eventId}.json`, accPayload);

    await env.DB.prepare(`
      INSERT INTO daily_expenses (
        tenant_id, gasto_id, fecha_operativa, concepto, concepto_norm, monto, creado_en,
        origin_device_id, origin_device_alias, databricks_synced, deleted, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'superadmin', 'Super-Admin', 1, 0, datetime('now'))
      ON CONFLICT(tenant_id, gasto_id) DO UPDATE SET
        concepto = excluded.concepto,
        concepto_norm = excluded.concepto_norm,
        monto = excluded.monto,
        databricks_synced = 1,
        deleted = 0,
        updated_at = datetime('now')
    `).bind(tenant.tenant_id, gastoId, fechaOp, concepto, conceptoNorm, monto, creadoEn).run();

    await pruneOldDailyRecords(env, tenant.tenant_id);
    return jsonResponse({ ok: true, expense: { ...gastoObj, databricks_synced: 1 }, file: written });
  }

  if (action === "superadmin_delete_expense") {
    const tenant = await requireValidTenant(env, payload.tenant_id);
    if (!tenant) return jsonResponse({ ok: false, error: "Local no encontrado." }, 404);

    const gastoId = String(payload.gasto_id || "").trim();
    if (!gastoId) return jsonResponse({ ok: false, error: "gasto_id es obligatorio." }, 400);

    const isoNow = getFallbackIsoCDMX();
    const fechaOp = /^\d{4}-\d{2}-\d{2}$/.test(String(payload.fecha_operativa || "").trim())
      ? String(payload.fecha_operativa).trim()
      : getFallbackFechaCDMX();
    const eventId = `cont_gastos_dia_del_${fechaOp}_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`;

    const accPayload = {
      action: "save_accounting",
      tenant_id: tenant.tenant_id,
      tipo_local: tenant.tipo_local,
      event_id: eventId,
      tipo_evento: "GASTOS_DIA",
      fecha_operativa: fechaOp,
      enviado_en: isoNow,
      origen_dispositivo: { device_id: "superadmin", device_alias: "Super-Admin Remoto" },
      gastos_dia: [],
      gastos_dia_eliminados: [gastoId],
      gastos_fijos: null,
      inversion_insumos: null
    };

    const written = await writeDatabricksVolumeJson(env, "raw_contaduria", tenant.tenant_id, `${eventId}.json`, accPayload);

    await env.DB.prepare(`
      INSERT INTO daily_expenses (
        tenant_id, gasto_id, fecha_operativa, concepto, concepto_norm, monto, creado_en,
        origin_device_id, origin_device_alias, databricks_synced, deleted, deleted_by_device_id, updated_at
      ) VALUES (?, ?, ?, '', '', 0, '', 'superadmin', 'Super-Admin', 1, 1, 'superadmin', datetime('now'))
      ON CONFLICT(tenant_id, gasto_id) DO UPDATE SET
        deleted = 1,
        databricks_synced = 1,
        deleted_by_device_id = 'superadmin',
        updated_at = datetime('now')
    `).bind(tenant.tenant_id, gastoId, fechaOp).run();

    return jsonResponse({ ok: true, gasto_id: gastoId, file: written });
  }

  if (action === "superadmin_save_accounting") {
    const tenant = await requireValidTenant(env, payload.tenant_id);
    if (!tenant) return jsonResponse({ ok: false, error: "Local no encontrado." }, 404);

    const tipoEvento = String(payload.tipo_evento || "").trim().toUpperCase();
    if (tipoEvento !== "GASTOS_FIJOS" && tipoEvento !== "INVERSION_INSUMOS") {
      return jsonResponse({ ok: false, error: "tipo_evento contable no soportado." }, 400);
    }

    const isoNow = getFallbackIsoCDMX();
    const fechaOp = /^\d{4}-\d{2}-\d{2}$/.test(String(payload.fecha_operativa || "").trim())
      ? String(payload.fecha_operativa).trim()
      : getFallbackFechaCDMX();
    const eventId = `cont_${tipoEvento.toLowerCase()}_${fechaOp}_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`;

    const accPayload = {
      action: "save_accounting",
      tenant_id: tenant.tenant_id,
      tipo_local: tenant.tipo_local,
      event_id: eventId,
      tipo_evento: tipoEvento,
      fecha_operativa: fechaOp,
      enviado_en: isoNow,
      origen_dispositivo: { device_id: "superadmin", device_alias: "Super-Admin Remoto" },
      gastos_dia: null,
      gastos_dia_eliminados: null,
      gastos_fijos: tipoEvento === "GASTOS_FIJOS" ? (payload.gastos_fijos || null) : null,
      inversion_insumos: tipoEvento === "INVERSION_INSUMOS" ? (payload.inversion_insumos || null) : null
    };

    const written = await writeDatabricksVolumeJson(env, "raw_contaduria", tenant.tenant_id, `${eventId}.json`, accPayload);
    return jsonResponse({ ok: true, file: written, tenant_id: tenant.tenant_id, enviado_en: isoNow });
  }

  if (action === "superadmin_clear_table") {
    const tenant = await requireValidTenant(env, payload.tenant_id);
    if (!tenant) return jsonResponse({ ok: false, error: "Local no encontrado." }, 404);

    const mesaId = String(payload.mesa_id || "").trim();
    if (!mesaId) return jsonResponse({ ok: false, error: "mesa_id es obligatorio." }, 400);

    await env.DB.prepare(`
      UPDATE active_tables
      SET version = version + 1,
          status = 'libre',
          comensales = 1,
          items_json = '{}',
          fecha_apertura = NULL,
          hora_apertura_corta = NULL,
          updated_by_device_id = 'superadmin',
          updated_by_alias = 'Super-Admin',
          updated_at = datetime('now')
      WHERE tenant_id = ? AND mesa_id = ?
    `).bind(tenant.tenant_id, mesaId).run();

    return jsonResponse({ ok: true, mesa_id: mesaId });
  }

  return jsonResponse({ ok: false, error: "Acción de Super-Admin no soportada." }, 400);
}

async function requireValidTenant(env, rawTenantId) {
  const tenantId = sanitizeFileSegment(String(rawTenantId || "").trim().toLowerCase(), "");
  if (!tenantId) return null;
  return await env.DB.prepare(`
    SELECT tenant_id, nombre, tipo_local, activo, config_version
    FROM tenants
    WHERE tenant_id = ?
    LIMIT 1
  `).bind(tenantId).first();
}

function getFallbackIsoCDMX() {
  const d = new Date(Date.now() - 6 * 3600000);
  return `${d.toISOString().slice(0, 19)}-06:00`;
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

function getFallbackFechaCDMX() {
  return new Date(Date.now() - 6 * 3600000).toISOString().slice(0, 10);
}

function normalizeConcept(text) {
  return String(text || "").trim().toLowerCase().replace(/\s+/g, " ");
}

function formatDailyOrderRow(row) {
  if (!row) return null;
  let parsed = {};
  try { parsed = JSON.parse(row.order_json || "{}"); } catch (_) {}
  return {
    ...parsed,
    orden_id: row.orden_id,
    fecha_operativa: row.fecha_operativa,
    origin_device_id: row.origin_device_id || parsed.origin_device_id || parsed.device_metadata?.device_id || null,
    origin_device_alias: row.origin_device_alias || parsed.origin_device_alias || parsed.device_metadata?.device_alias || "Terminal",
    databricks_synced: Number(row.databricks_synced) === 1 ? 1 : 0,
    updated_at: row.updated_at || null
  };
}

function formatDailyExpenseRow(row) {
  if (!row) return null;
  return {
    gasto_id: row.gasto_id,
    fecha_operativa: row.fecha_operativa,
    concepto: row.concepto,
    monto: Number(row.monto) || 0,
    creado_en: row.creado_en,
    origin_device_id: row.origin_device_id || null,
    origin_device_alias: row.origin_device_alias || "Terminal",
    databricks_synced: Number(row.databricks_synced) === 1 ? 1 : 0,
    updated_at: row.updated_at || null
  };
}

// Lazily prunes D1 daily rows already synced to Databricks after 2 days to preserve free-tier storage
async function pruneOldDailyRecords(env, tenantId) {
  try {
    await env.DB.prepare(`
      DELETE FROM daily_orders
      WHERE tenant_id = ? AND databricks_synced = 1 AND fecha_operativa < date('now', '-2 days')
    `).bind(tenantId).run();
    await env.DB.prepare(`
      DELETE FROM daily_expenses
      WHERE tenant_id = ? AND databricks_synced = 1 AND fecha_operativa < date('now', '-2 days')
    `).bind(tenantId).run();
  } catch (_) {}
}

async function handleGetCierreHoy(url, auth, env) {
  const fechaParam = String(url.searchParams.get("fecha") || "").trim();
  const fecha = /^\d{4}-\d{2}-\d{2}$/.test(fechaParam) ? fechaParam : getFallbackFechaCDMX();

  const [ordersRes, expensesRes, tablesRes] = await Promise.all([
    env.DB.prepare(`
      SELECT orden_id, fecha_operativa, order_json, origin_device_id, origin_device_alias,
             databricks_synced, deleted, updated_at
      FROM daily_orders
      WHERE tenant_id = ? AND fecha_operativa = ?
    `).bind(auth.tenant_id, fecha).all(),
    env.DB.prepare(`
      SELECT gasto_id, fecha_operativa, concepto, monto, creado_en,
             origin_device_id, origin_device_alias, databricks_synced, deleted, updated_at
      FROM daily_expenses
      WHERE tenant_id = ? AND fecha_operativa = ?
    `).bind(auth.tenant_id, fecha).all(),
    env.DB.prepare(`
      SELECT mesa_id, version, status, comensales, items_json, fecha_apertura, hora_apertura_corta,
             updated_by_device_id, updated_by_alias, updated_at
      FROM active_tables
      WHERE tenant_id = ?
    `).bind(auth.tenant_id).all()
  ]);

  const orders = [];
  const deletedOrderIds = [];
  for (const r of (ordersRes.results || [])) {
    if (Number(r.deleted) === 1) deletedOrderIds.push(r.orden_id);
    else orders.push(formatDailyOrderRow(r));
  }

  const expenses = [];
  const deletedExpenseIds = [];
  for (const r of (expensesRes.results || [])) {
    if (Number(r.deleted) === 1) deletedExpenseIds.push(r.gasto_id);
    else expenses.push(formatDailyExpenseRow(r));
  }

  const tables = (tablesRes.results || []).map(formatTableRow);

  return jsonResponse({
    ok: true,
    fecha,
    orders,
    expenses,
    deleted_order_ids: deletedOrderIds,
    deleted_expense_ids: deletedExpenseIds,
    tables
  });
}

async function handleUpsertDailyOrder(payload, auth, env) {
  const order = payload.order;
  if (!order || !order.orden_id || !order.fecha_operativa) {
    return jsonResponse({ ok: false, error: "Orden inválida: orden_id y fecha_operativa requeridos." }, 400);
  }

  const ordenId = String(order.orden_id).trim();
  const fechaOperativa = String(order.fecha_operativa).trim();
  const existing = await env.DB.prepare(`
    SELECT orden_id, databricks_synced, deleted
    FROM daily_orders
    WHERE tenant_id = ? AND orden_id = ?
    LIMIT 1
  `).bind(auth.tenant_id, ordenId).first();

  if (existing) {
    if (Number(existing.deleted) === 1) {
      return jsonResponse({ ok: true, deleted: true, orden_id: ordenId });
    }
    return jsonResponse({
      ok: true,
      idempotent: true,
      orden_id: ordenId,
      databricks_synced: Number(existing.databricks_synced) === 1 ? 1 : 0
    });
  }

  const originId = String(order.origin_device_id || order.device_metadata?.device_id || auth.device_id);
  const originAlias = String(order.origin_device_alias || order.device_metadata?.device_alias || auth.device_alias || "Terminal").slice(0, 60);
  const cleanOrder = {
    ...order,
    orden_id: ordenId,
    fecha_operativa: fechaOperativa,
    origin_device_id: originId,
    origin_device_alias: originAlias
  };

  await env.DB.prepare(`
    INSERT OR IGNORE INTO daily_orders (
      tenant_id, orden_id, fecha_operativa, order_json,
      origin_device_id, origin_device_alias, databricks_synced, deleted, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, datetime('now'))
  `).bind(auth.tenant_id, ordenId, fechaOperativa, JSON.stringify(cleanOrder), originId, originAlias).run();

  return jsonResponse({ ok: true, orden_id: ordenId });
}

async function handleDeleteDailyOrder(payload, auth, env) {
  const ordenId = String(payload.orden_id || "").trim();
  const fechaOperativa = String(payload.fecha_operativa || getFallbackFechaCDMX()).trim();
  if (!ordenId) {
    return jsonResponse({ ok: false, error: "orden_id es obligatorio." }, 400);
  }

  const existing = await env.DB.prepare(`
    SELECT databricks_synced FROM daily_orders WHERE tenant_id = ? AND orden_id = ? LIMIT 1
  `).bind(auth.tenant_id, ordenId).first();
  const alreadySynced = Number(existing?.databricks_synced) === 1 ? 1 : 0;

  const upd = await env.DB.prepare(`
    UPDATE daily_orders
    SET deleted = 1, deleted_by_device_id = ?, updated_at = datetime('now')
    WHERE tenant_id = ? AND orden_id = ?
  `).bind(auth.device_id, auth.tenant_id, ordenId).run();

  if (!upd?.meta?.changes) {
    await env.DB.prepare(`
      INSERT OR IGNORE INTO daily_orders (
        tenant_id, orden_id, fecha_operativa, order_json,
        origin_device_id, origin_device_alias, databricks_synced, deleted, deleted_by_device_id, updated_at
      ) VALUES (?, ?, ?, '{}', ?, ?, 0, 1, ?, datetime('now'))
    `).bind(auth.tenant_id, ordenId, fechaOperativa, auth.device_id, auth.device_alias || "Terminal", auth.device_id).run();
  }

  return jsonResponse({ ok: true, orden_id: ordenId, databricks_synced: alreadySynced });
}

async function handleUpsertDailyExpense(payload, auth, env) {
  const expense = payload.expense;
  if (!expense || !expense.gasto_id || !expense.fecha_operativa || !expense.concepto) {
    return jsonResponse({ ok: false, error: "Gasto inválido: gasto_id, fecha_operativa y concepto requeridos." }, 400);
  }

  const gastoId = String(expense.gasto_id).trim();
  const fechaOperativa = String(expense.fecha_operativa).trim();
  const concepto = String(expense.concepto).trim();
  const conceptoNorm = normalizeConcept(concepto);
  const monto = Number(expense.monto);
  const creadoEn = String(expense.creado_en || new Date().toISOString());

  if (!conceptoNorm || Number.isNaN(monto) || monto <= 0) {
    return jsonResponse({ ok: false, error: "Concepto o monto inválido." }, 400);
  }

  const existing = await env.DB.prepare(`
    SELECT gasto_id, fecha_operativa, concepto, monto, creado_en,
           origin_device_id, origin_device_alias, databricks_synced, deleted, updated_at
    FROM daily_expenses
    WHERE tenant_id = ? AND gasto_id = ?
    LIMIT 1
  `).bind(auth.tenant_id, gastoId).first();

  if (existing) {
    if (Number(existing.deleted) === 1) {
      return jsonResponse({ ok: true, deleted: true, gasto_id: gastoId });
    }
    return jsonResponse({
      ok: true,
      idempotent: true,
      expense: formatDailyExpenseRow(existing)
    });
  }

  // Prevent accidental double-taps or near-simultaneous duplicate entries across devices within 120s
  if (!payload.allow_duplicate) {
    const dup = await env.DB.prepare(`
      SELECT gasto_id, fecha_operativa, concepto, monto, creado_en,
             origin_device_id, origin_device_alias, databricks_synced, updated_at
      FROM daily_expenses
      WHERE tenant_id = ? AND fecha_operativa = ? AND deleted = 0
        AND concepto_norm = ? AND ABS(monto - ?) < 0.005
        AND updated_at >= datetime('now', '-120 seconds')
      ORDER BY updated_at DESC
      LIMIT 1
    `).bind(auth.tenant_id, fechaOperativa, conceptoNorm, monto).first();

    if (dup) {
      return jsonResponse({
        ok: false,
        duplicate_warning: true,
        error: `Posible salida duplicada: "${dup.concepto}" ($${Number(dup.monto).toFixed(2)}) ya fue registrada por ${dup.origin_device_alias || "otro dispositivo"} hace menos de 2 minutos.`,
        existing_expense: formatDailyExpenseRow(dup)
      }, 409);
    }
  }

  const originId = String(expense.origin_device_id || auth.device_id);
  const originAlias = String(expense.origin_device_alias || auth.device_alias || "Terminal").slice(0, 60);

  await env.DB.prepare(`
    INSERT OR IGNORE INTO daily_expenses (
      tenant_id, gasto_id, fecha_operativa, concepto, concepto_norm, monto, creado_en,
      origin_device_id, origin_device_alias, databricks_synced, deleted, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, datetime('now'))
  `).bind(
    auth.tenant_id, gastoId, fechaOperativa, concepto, conceptoNorm, monto, creadoEn,
    originId, originAlias
  ).run();

  return jsonResponse({
    ok: true,
    expense: {
      gasto_id: gastoId,
      fecha_operativa: fechaOperativa,
      concepto,
      monto,
      creado_en: creadoEn,
      origin_device_id: originId,
      origin_device_alias: originAlias,
      databricks_synced: 0
    }
  });
}

async function handleDeleteDailyExpense(payload, auth, env) {
  const gastoId = String(payload.gasto_id || "").trim();
  const fechaOperativa = String(payload.fecha_operativa || getFallbackFechaCDMX()).trim();
  if (!gastoId) {
    return jsonResponse({ ok: false, error: "gasto_id es obligatorio." }, 400);
  }

  const existing = await env.DB.prepare(`
    SELECT databricks_synced FROM daily_expenses WHERE tenant_id = ? AND gasto_id = ? LIMIT 1
  `).bind(auth.tenant_id, gastoId).first();
  const alreadySynced = Number(existing?.databricks_synced) === 1 ? 1 : 0;

  const upd = await env.DB.prepare(`
    UPDATE daily_expenses
    SET deleted = 1, deleted_by_device_id = ?, updated_at = datetime('now')
    WHERE tenant_id = ? AND gasto_id = ?
  `).bind(auth.device_id, auth.tenant_id, gastoId).run();

  if (!upd?.meta?.changes) {
    await env.DB.prepare(`
      INSERT OR IGNORE INTO daily_expenses (
        tenant_id, gasto_id, fecha_operativa, concepto, concepto_norm, monto, creado_en,
        origin_device_id, origin_device_alias, databricks_synced, deleted, deleted_by_device_id, updated_at
      ) VALUES (?, ?, ?, '', '', 0, '', ?, ?, 0, 1, ?, datetime('now'))
    `).bind(auth.tenant_id, gastoId, fechaOperativa, auth.device_id, auth.device_alias || "Terminal", auth.device_id).run();
  }

  return jsonResponse({ ok: true, gasto_id: gastoId, databricks_synced: alreadySynced });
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
      if (resource === "cierre") {
        return await handleGetCierreHoy(url, auth, env);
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

        // Allow Super-Admin authentication without consuming a stall device activation token
        if (payload.action === "verify_admin") {
          const pwd = String(payload.password || "");
          if (Boolean(env.SUPER_ADMIN_KEY) && pwd === env.SUPER_ADMIN_KEY) {
            return jsonResponse({ ok: true, role: "superadmin", super_admin_key: env.SUPER_ADMIN_KEY });
          }
          const auth = await autenticarDispositivo(request, env);
          if (!auth) {
            return jsonResponse({ ok: false, error: "Contraseña incorrecta o dispositivo no activado." }, 401);
          }
          if (Boolean(auth.admin_pin) && pwd === auth.admin_pin) {
            return jsonResponse({ ok: true, role: "local_admin" });
          }
          return jsonResponse({ ok: false, error: "Contraseña o PIN incorrecto." }, 401);
        }

        const auth = await autenticarDispositivo(request, env);
        if (!auth) {
          return jsonResponse({ ok: false, error: "Dispositivo no activado o token revocado." }, 401);
        }

        if (payload.action === "sync_table_state") {
          return await handleSyncTableState(payload, auth, env);
        }

        if (payload.action === "close_table_state") {
          return await handleCloseTableState(payload, auth, env);
        }

        if (payload.action === "upsert_daily_order") {
          return await handleUpsertDailyOrder(payload, auth, env);
        }

        if (payload.action === "delete_daily_order") {
          return await handleDeleteDailyOrder(payload, auth, env);
        }

        if (payload.action === "upsert_daily_expense") {
          return await handleUpsertDailyExpense(payload, auth, env);
        }

        if (payload.action === "delete_daily_expense") {
          return await handleDeleteDailyExpense(payload, auth, env);
        }

        // Stamp authoritative tenant metadata server-side and deduplicate against D1 before writing to Databricks Volumes
        if (payload.action === "save_accounting") {
          const stamped = {
            ...payload,
            tenant_id: auth.tenant_id,
            tipo_local: auth.tipo_local
          };

          if (stamped.tipo_evento === "GASTOS_DIA") {
            const gastosEntrada = Array.isArray(stamped.gastos_dia) ? stamped.gastos_dia : [];
            const eliminadosIds = Array.isArray(stamped.gastos_dia_eliminados) ? stamped.gastos_dia_eliminados : [];

            const yaSincronizadosODeleted = new Set();
            if (gastosEntrada.length > 0) {
              const ids = gastosEntrada.map(g => String(g.gasto_id || "")).filter(Boolean);
              if (ids.length > 0) {
                const placeholders = ids.map(() => "?").join(", ");
                const resCheck = await env.DB.prepare(`
                  SELECT gasto_id, databricks_synced, deleted
                  FROM daily_expenses
                  WHERE tenant_id = ? AND gasto_id IN (${placeholders})
                `).bind(auth.tenant_id, ...ids).all();
                for (const row of (resCheck.results || [])) {
                  if (Number(row.databricks_synced) === 1 || Number(row.deleted) === 1) {
                    yaSincronizadosODeleted.add(row.gasto_id);
                  }
                }
              }
            }

            const gastosFiltrados = gastosEntrada.filter(g => g?.gasto_id && !yaSincronizadosODeleted.has(g.gasto_id));
            if (gastosFiltrados.length === 0 && eliminadosIds.length === 0) {
              return jsonResponse({ ok: true, already_synced: true, tenant_id: auth.tenant_id });
            }

            stamped.gastos_dia = gastosFiltrados;
            const fileName = `${stamped.event_id || "cont_" + Date.now()}.json`;
            const written = await writeDatabricksVolumeJson(env, "raw_contaduria", auth.tenant_id, fileName, stamped);

            for (const g of gastosFiltrados) {
              const gFecha = String(g.fecha_operativa || stamped.fecha_operativa || getFallbackFechaCDMX());
              const gConcepto = String(g.concepto || "");
              const gNorm = normalizeConcept(gConcepto);
              const gMonto = Number(g.monto) || 0;
              const gCreado = String(g.creado_en || stamped.enviado_en || new Date().toISOString());
              const gOrigId = String(g.origin_device_id || auth.device_id);
              const gOrigAlias = String(g.origin_device_alias || auth.device_alias || "Terminal").slice(0, 60);
              await env.DB.prepare(`
                INSERT INTO daily_expenses (
                  tenant_id, gasto_id, fecha_operativa, concepto, concepto_norm, monto, creado_en,
                  origin_device_id, origin_device_alias, databricks_synced, deleted, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, datetime('now'))
                ON CONFLICT(tenant_id, gasto_id) DO UPDATE SET
                  databricks_synced = 1,
                  updated_at = datetime('now')
              `).bind(auth.tenant_id, g.gasto_id, gFecha, gConcepto, gNorm, gMonto, gCreado, gOrigId, gOrigAlias).run();
            }

            for (const elimId of eliminadosIds) {
              const elimClean = String(elimId || "").trim();
              if (!elimClean) continue;
              const fOp = String(stamped.fecha_operativa || getFallbackFechaCDMX());
              await env.DB.prepare(`
                INSERT INTO daily_expenses (
                  tenant_id, gasto_id, fecha_operativa, concepto, concepto_norm, monto, creado_en,
                  origin_device_id, origin_device_alias, databricks_synced, deleted, deleted_by_device_id, updated_at
                ) VALUES (?, ?, ?, '', '', 0, '', ?, ?, 1, 1, ?, datetime('now'))
                ON CONFLICT(tenant_id, gasto_id) DO UPDATE SET
                  deleted = 1,
                  databricks_synced = 1,
                  deleted_by_device_id = COALESCE(deleted_by_device_id, excluded.deleted_by_device_id),
                  updated_at = datetime('now')
              `).bind(auth.tenant_id, elimClean, fOp, auth.device_id, auth.device_alias || "Terminal", auth.device_id).run();
            }

            await pruneOldDailyRecords(env, auth.tenant_id);
            return jsonResponse({ ok: true, file: written, tenant_id: auth.tenant_id });
          }

          const fileName = `${payload.event_id || "cont_" + Date.now()}.json`;
          const written = await writeDatabricksVolumeJson(env, "raw_contaduria", auth.tenant_id, fileName, stamped);
          return jsonResponse({ ok: true, file: written, tenant_id: auth.tenant_id });
        }

        const ordenesEntrada = Array.isArray(payload.ordenes) ? payload.ordenes : [];
        const cancelacionesIds = Array.isArray(payload.limpieza_registros?.ordenes_canceladas)
          ? payload.limpieza_registros.ordenes_canceladas
          : [];

        const ordenesYaProcesadas = new Set();
        if (ordenesEntrada.length > 0) {
          const ids = ordenesEntrada.map(o => String(o.orden_id || "")).filter(Boolean);
          if (ids.length > 0) {
            const placeholders = ids.map(() => "?").join(", ");
            const resCheck = await env.DB.prepare(`
              SELECT orden_id, databricks_synced, deleted
              FROM daily_orders
              WHERE tenant_id = ? AND orden_id IN (${placeholders})
            `).bind(auth.tenant_id, ...ids).all();
            for (const row of (resCheck.results || [])) {
              if (Number(row.databricks_synced) === 1 || Number(row.deleted) === 1) {
                ordenesYaProcesadas.add(row.orden_id);
              }
            }
          }
        }

        const ordenesFiltradas = ordenesEntrada.filter(o => o?.orden_id && !ordenesYaProcesadas.has(o.orden_id));
        if (ordenesFiltradas.length === 0 && cancelacionesIds.length === 0) {
          return jsonResponse({ ok: true, already_synced: true, tenant_id: auth.tenant_id });
        }

        const stampedCloseout = {
          ...payload,
          tenant_id: auth.tenant_id,
          tipo_local: auth.tipo_local,
          ordenes: ordenesFiltradas,
          resumen_lote: {
            ...(payload.resumen_lote || {}),
            cantidad_ordenes_nuevas: ordenesFiltradas.length,
            cantidad_ordenes_canceladas: cancelacionesIds.length,
            suma_total_pesos: ordenesFiltradas.reduce((acc, o) => acc + (Number(o.total) || 0), 0),
            suma_comensales: ordenesFiltradas.reduce((acc, o) => acc + (Number(o.comensales) || 0), 0)
          }
        };
        const fileName = `${payload.batch_id || "cierre_" + Date.now()}.json`;
        const written = await writeDatabricksVolumeJson(env, "raw_cierres", auth.tenant_id, fileName, stampedCloseout);

        for (const o of ordenesFiltradas) {
          const oFecha = String(o.fecha_operativa || payload.fecha_operativa_corte || getFallbackFechaCDMX());
          const oOrigId = String(o.origin_device_id || o.device_metadata?.device_id || auth.device_id);
          const oOrigAlias = String(o.origin_device_alias || o.device_metadata?.device_alias || auth.device_alias || "Terminal").slice(0, 60);
          await env.DB.prepare(`
            INSERT INTO daily_orders (
              tenant_id, orden_id, fecha_operativa, order_json,
              origin_device_id, origin_device_alias, databricks_synced, deleted, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 1, 0, datetime('now'))
            ON CONFLICT(tenant_id, orden_id) DO UPDATE SET
              databricks_synced = 1,
              updated_at = datetime('now')
          `).bind(auth.tenant_id, o.orden_id, oFecha, JSON.stringify(o), oOrigId, oOrigAlias).run();
        }

        const detalleCancMap = new Map(
          (Array.isArray(payload.limpieza_registros?.detalle_cancelaciones) ? payload.limpieza_registros.detalle_cancelaciones : [])
            .map(c => [c.orden_id, c])
        );
        for (const cancId of cancelacionesIds) {
          const cancClean = String(cancId || "").trim();
          if (!cancClean) continue;
          const cancDet = detalleCancMap.get(cancClean);
          const cFecha = String(cancDet?.fecha_operativa || payload.fecha_operativa_corte || getFallbackFechaCDMX());
          await env.DB.prepare(`
            INSERT INTO daily_orders (
              tenant_id, orden_id, fecha_operativa, order_json,
              origin_device_id, origin_device_alias, databricks_synced, deleted, deleted_by_device_id, updated_at
            ) VALUES (?, ?, ?, '{}', ?, ?, 1, 1, ?, datetime('now'))
            ON CONFLICT(tenant_id, orden_id) DO UPDATE SET
              deleted = 1,
              databricks_synced = 1,
              deleted_by_device_id = COALESCE(deleted_by_device_id, excluded.deleted_by_device_id),
              updated_at = datetime('now')
          `).bind(auth.tenant_id, cancClean, cFecha, auth.device_id, auth.device_alias || "Terminal", auth.device_id).run();
        }

        await pruneOldDailyRecords(env, auth.tenant_id);
        return jsonResponse({ ok: true, file: written, tenant_id: auth.tenant_id });
      } catch (err) {
        return jsonResponse({ ok: false, error: err.message }, 500);
      }
    }

    return jsonResponse({ ok: false, error: "Método no permitido." }, 405);
  }
};
