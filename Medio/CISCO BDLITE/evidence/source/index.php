<?php
?><!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BDLITE | Edge Telemetry & Asset Vault</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: #090d16; color: #e2e8f0; font-family: 'Segoe UI', system-ui, sans-serif; line-height: 1.6; }
  .nav { background: #0f172a; border-bottom: 1px solid #1e293b; padding: 18px 40px; display: flex; justify-content: space-between; align-items: center; }
  .brand { font-size: 1.25rem; font-weight: 700; color: #38bdf8; letter-spacing: 1px; }
  .badge { background: rgba(56,189,248,0.12); color: #38bdf8; padding: 4px 12px; border-radius: 999px; font-size: 0.78rem; border: 1px solid rgba(56,189,248,0.3); }
  .hero { max-width: 960px; margin: 70px auto 40px; padding: 0 24px; text-align: center; }
  .hero h1 { font-size: 2.6rem; color: #f8fafc; margin-bottom: 16px; }
  .hero p { color: #94a3b8; font-size: 1.1rem; max-width: 680px; margin: 0 auto 36px; }
  .grid { max-width: 960px; margin: 0 auto 60px; padding: 0 24px; display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 20px; }
  .card { background: #111827; border: 1px solid #1e293b; border-radius: 10px; padding: 24px; }
  .card h3 { color: #f8fafc; margin-bottom: 8px; font-size: 1.05rem; }
  .card p { color: #94a3b8; font-size: 0.92rem; }
  .status-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #22c55e; margin-right: 8px; }
  .footer { text-align: center; padding: 30px; border-top: 1px solid #1e293b; color: #64748b; font-size: 0.85rem; }
</style>
</head>
<body>
  <nav class="nav">
    <div class="brand">BDLITE CORE v2.4</div>
    <span class="badge"><span class="status-dot"></span>Cluster Operational</span>
  </nav>
  <section class="hero">
    <h1>Infraestructura de Telemetría y Bóveda de Activos</h1>
    <p>Plataforma interna de monitoreo de nodos perimetrales, sincronización de activos críticos y registro de auditoría de red.</p>
  </section>
  <section class="grid">
    <div class="card">
      <h3>Nodos Perimetrales</h3>
      <p>Supervisión continua de latencia y disponibilidad en segmentos corporativos de alta prioridad.</p>
    </div>
    <div class="card">
      <h3>Inventario Centralizado</h3>
      <p>Control de activos restringidos y registros históricos bajo políticas de acceso autenticado.</p>
    </div>
    <div class="card">
      <h3>Soporte Operativo</h3>
      <p>Para incidencias de acceso administrativo contactar con el operador principal: <strong>admin</strong>.</p>
    </div>
  </section>
  <footer class="footer">
    BDLITE Systems &mdash; Maintained by admin &mdash; Internal Network Only
  </footer>
</body>
</html>
