<?php
session_start();
if (empty($_SESSION['bdlite_auth'])) {
    header('Location: login.php');
    exit;
}
$search = $_GET['search'] ?? '';
$rows = [];
$sql_error = '';
if (isset($_GET['search'])) {
    $db = new SQLite3('/var/lib/bdlite/bdlite.db', SQLITE3_OPEN_READONLY);
    $query = "SELECT id, asset_code, hostname, ip_addr, status FROM assets WHERE status = 'ACTIVE' AND hostname LIKE '%$search%'";
    $result = @$db->query($query);
    if ($result === false) {
        $sql_error = 'SQL Syntax Error: ' . $db->lastErrorMsg();
    } else {
        while ($row = $result->fetchArray(SQLITE3_NUM)) {
            $rows[] = $row;
        }
    }
    $db->close();
}
?><!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BDLITE | Inventario de Activos</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: #090d16; color: #e2e8f0; font-family: 'Segoe UI', system-ui, sans-serif; }
  .nav { background: #0f172a; border-bottom: 1px solid #1e293b; padding: 16px 36px; display: flex; justify-content: space-between; align-items: center; }
  .brand { font-size: 1.15rem; font-weight: 700; color: #38bdf8; }
  .nav-links a { color: #94a3b8; text-decoration: none; margin-left: 20px; font-size: 0.9rem; }
  .nav-links a:hover { color: #f8fafc; }
  .container { max-width: 960px; margin: 40px auto; padding: 0 24px; }
  .panel { background: #111827; border: 1px solid #1e293b; border-radius: 12px; padding: 28px; }
  h1 { font-size: 1.5rem; color: #f8fafc; margin-bottom: 16px; }
  .search-form { display: flex; gap: 12px; margin-bottom: 24px; }
  .search-form input { flex: 1; padding: 11px 14px; background: #0b1120; border: 1px solid #1e293b; border-radius: 6px; color: #f8fafc; font-size: 0.95rem; }
  .search-form button { padding: 11px 24px; background: #0284c7; border: none; border-radius: 6px; color: #fff; font-weight: 600; cursor: pointer; }
  .err { background: rgba(234,179,8,0.12); border: 1px solid rgba(234,179,8,0.45); color: #fde047; padding: 12px 16px; border-radius: 6px; font-family: monospace; font-size: 0.88rem; margin-bottom: 20px; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; }
  th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid #1e293b; font-size: 0.9rem; }
  th { color: #38bdf8; background: #0b1120; }
  tr:hover { background: rgba(30,41,59,0.4); }
</style>
</head>
<body>
  <nav class="nav">
    <div class="brand">BDLITE | Inventario de Activos</div>
    <div class="nav-links">
      <a href="/dashboard.php">Inicio</a>
      <a href="/assets.php">Inventario de Activos</a>
      <a href="/logout.php">Cerrar Sesión</a>
    </div>
  </nav>
  <div class="container">
    <div class="panel">
      <h1>Buscador de Activos de Red</h1>
      <form class="search-form" method="GET" action="/assets.php">
        <input type="text" name="search" value="<?php echo htmlspecialchars($search); ?>" placeholder="Buscar por hostname o código (ej. core)">
        <button type="submit">Buscar</button>
      </form>
      <?php if ($sql_error !== ''): ?>
        <div class="err"><?php echo htmlspecialchars($sql_error); ?></div>
      <?php endif; ?>
      <?php if (isset($_GET['search']) && $sql_error === ''): ?>
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Código</th>
              <th>Hostname</th>
              <th>IP</th>
              <th>Estado</th>
            </tr>
          </thead>
          <tbody>
            <?php if (count($rows) === 0): ?>
              <tr><td colspan="5" style="color:#64748b;">No se encontraron activos coincidentes.</td></tr>
            <?php else: ?>
              <?php foreach ($rows as $r): ?>
                <tr>
                  <td><?php echo htmlspecialchars((string)$r[0]); ?></td>
                  <td><?php echo htmlspecialchars((string)$r[1]); ?></td>
                  <td><?php echo htmlspecialchars((string)$r[2]); ?></td>
                  <td><?php echo htmlspecialchars((string)$r[3]); ?></td>
                  <td><?php echo htmlspecialchars((string)$r[4]); ?></td>
                </tr>
              <?php endforeach; ?>
            <?php endif; ?>
          </tbody>
        </table>
      <?php endif; ?>
    </div>
  </div>
</body>
</html>
