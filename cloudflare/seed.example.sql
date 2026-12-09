-- Template seed for the initial tenant (Taqueria El Jarocho).
-- Copy to seed.local.sql (git-ignored) or replace the placeholder PIN and activation code
-- directly inside the Cloudflare D1 Console before executing.

INSERT OR IGNORE INTO tenants (
  tenant_id,
  nombre,
  tipo_local,
  activo,
  max_dispositivos,
  admin_pin,
  config_version,
  config_json
) VALUES (
  'el_jarocho',
  'Carnitas El Jarocho',
  'taqueria',
  1,
  3,
  'REPLACE_WITH_LOCAL_ADMIN_PIN',
  1,
  '{
    "nombre_corto": "EL JAROCHO",
    "dias_operativos_semana": 6,
    "precio_kilo_default": 340,
    "etiqueta_zona": "Chory",
    "nota_izquierda": "Izquierda (5-6)",
    "nota_derecha": "Derecha (1-4)",
    "ubicaciones": [
      { "id": "Llevar 1", "etiqueta": "🥡 Llevar 1", "tipo": "llevar" },
      { "id": "Llevar 2", "etiqueta": "🥡 Llevar 2", "tipo": "llevar" },
      { "id": "Llevar 3", "etiqueta": "🥡 Llevar 3", "tipo": "llevar" },
      { "id": "Mesa 1", "etiqueta": "Mesa 1", "tipo": "mesa", "col": 2, "row": 2 },
      { "id": "Mesa 2", "etiqueta": "Mesa 2", "tipo": "mesa", "col": 2, "row": 3 },
      { "id": "Mesa 3", "etiqueta": "Mesa 3", "tipo": "mesa", "col": 2, "row": 4 },
      { "id": "Mesa 4", "etiqueta": "Mesa 4", "tipo": "mesa", "col": 2, "row": 5 },
      { "id": "Mesa 5", "etiqueta": "Mesa 5", "tipo": "mesa", "col": 1, "row": 4 },
      { "id": "Mesa 6", "etiqueta": "Mesa 6", "tipo": "mesa", "col": 1, "row": 5 }
    ],
    "catalogo": [
      {
        "id": 1, "nombre": "Tacos", "precio": 28, "icono": "🌮", "tipo": "unitario",
        "personalizable": true, "modo_opciones": "carnes",
        "singular": "taco", "plural": "tacos",
        "opciones": ["Maciza", "Cuero", "Chamorro", "Barriga", "Buche", "Costilla", "Lengua"]
      },
      {
        "id": 2, "nombre": "Tortas", "precio": 50, "icono": "🥖", "tipo": "unitario",
        "personalizable": true, "modo_opciones": "carnes",
        "singular": "torta", "plural": "tortas",
        "opciones": ["Maciza", "Cuero", "Chamorro", "Barriga", "Buche", "Costilla", "Lengua"]
      },
      {
        "id": 3, "nombre": "Gorditas", "precio": 40, "icono": "🫓", "tipo": "unitario",
        "personalizable": true, "modo_opciones": "carnes",
        "singular": "gordita", "plural": "gorditas",
        "opciones": ["Maciza", "Cuero", "Chamorro", "Barriga", "Buche", "Costilla", "Lengua"]
      },
      {
        "id": 4, "nombre": "Refrescos", "precio": 28, "icono": "🥤", "tipo": "unitario",
        "personalizable": true, "modo_opciones": "contadores",
        "opciones": [
          { "slug": "coca", "nombre": "Coca", "singular": "coca", "plural": "cocas" },
          { "slug": "jarrito", "nombre": "Jarrito", "singular": "jarrito", "plural": "jarritos" },
          { "slug": "boing", "nombre": "Boing", "singular": "boing", "plural": "boings" }
        ]
      },
      {
        "id": 5, "nombre": "Carnitas x Kg", "precio": 340, "icono": "⚖️", "tipo": "pesable",
        "personalizable": true, "modo_opciones": "carnes",
        "opciones": ["Maciza", "Cuero", "Chamorro", "Barriga", "Buche", "Costilla", "Lengua"]
      }
    ]
  }'
);

INSERT OR IGNORE INTO activation_codes (code, tenant_id, max_uses, active)
VALUES ('REPLACE_WITH_ACTIVATION_CODE', 'el_jarocho', 3, 1);
