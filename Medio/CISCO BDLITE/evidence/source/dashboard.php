<?php
session_start();
if (empty($_SESSION['bdlite_auth'])) {
    header('Location: login.php');
    exit;
}
?><!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BDLITE | Panel de Control</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: #090d16; color: #e2e8f0; font-family: 'Segoe UI', system-ui, sans-serif; }
  .nav { background: #0f172a; border-bottom: 1px solid #1e293b; padding: 16px 36px; display: flex; justify-content: space-between; align-items: center; }
  .brand { font-size: 1.15rem; font-weight: 700; color: #38bdf8; }
  .nav-links a { color: #94a3b8; text-decoration: none; margin-left: 20px; font-size: 0.9rem; }
  .nav-links a:hover { color: #f8fafc; }
  .container { max-width: 900px; margin: 48px auto; padding: 0 24px; }
  .panel { background: #111827; border: 1px solid #1e293b; border-radius: 12px; padding: 28px; margin-bottom: 24px; }
  h1 { font-size: 1.6rem; color: #f8fafc; margin-bottom: 10px; }
  .flag-box { background: rgba(34,197,94,0.1); border: 1px solid rgba(34,197,94,0.35); color: #86efac; padding: 14px 18px; border-radius: 8px; font-family: monospace; font-size: 1rem; margin: 18px 0; }
  .btn { display: inline-block; background: #0284c7; color: #fff; padding: 11px 22px; border-radius: 6px; text-decoration: none; font-weight: 600; font-size: 0.92rem; }
  .btn:hover { background: #0369a1; }
</style>
</head>
<body>
  <nav class="nav">
    <div class="brand">BDLITE | Operador: <?php echo htmlspecialchars($_SESSION['bdlite_user']); ?></div>
    <div class="nav-links">
      <a href="/dashboard.php">Inicio</a>
      <a href="/assets.php">Inventario de Activos</a>
      <a href="/logout.php">Cerrar Sesión</a>
    </div>
  </nav>
  <div class="container">
    <div class="panel">
      <h1>Consola Administrativa de Telemetría</h1>
      <p style="color:#94a3b8;">Sesión verificada. Acceso autorizado al módulo interno de gestión de activos.</p>
      <div class="flag-box">
        Flag de Acceso (Task 5): CISCO_BDLITE{REDACTADO}
      </div>
      <a href="/assets.php" class="btn">Consultar Inventario de Activos</a>
    </div>
  </div>
</body>
</html>
