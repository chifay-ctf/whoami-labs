<?php
session_start();
if (!empty($_SESSION['bdlite_auth'])) {
    header('Location: dashboard.php');
    exit;
}
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $user = trim($_POST['username'] ?? '');
    $pass = trim($_POST['password'] ?? '');
    if ($user === '' || $pass === '') {
        $error = 'Debe ingresar usuario y contraseña.';
    } else {
        $db = new SQLite3('/var/lib/bdlite/bdlite.db', SQLITE3_OPEN_READONLY);
        $stmt = $db->prepare('SELECT id, username, role FROM users WHERE username = :u AND password = :p LIMIT 1');
        $stmt->bindValue(':u', $user, SQLITE3_TEXT);
        $stmt->bindValue(':p', $pass, SQLITE3_TEXT);
        $res = $stmt->execute();
        $row = $res->fetchArray(SQLITE3_ASSOC);
        $db->close();
        if ($row) {
            $_SESSION['bdlite_auth'] = true;
            $_SESSION['bdlite_user'] = $row['username'];
            $_SESSION['bdlite_role'] = $row['role'];
            header('Location: dashboard.php');
            exit;
        } else {
            $error = 'Credenciales de acceso incorrectas.';
        }
    }
}
?><!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BDLITE | Acceso Administrativo</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: #090d16; color: #e2e8f0; font-family: 'Segoe UI', system-ui, sans-serif; display: flex; justify-content: center; align-items: center; min-height: 100vh; }
  .box { background: #111827; border: 1px solid #1e293b; border-radius: 12px; padding: 36px; width: 100%; max-width: 400px; box-shadow: 0 20px 50px rgba(0,0,0,0.5); }
  h2 { color: #38bdf8; text-align: center; margin-bottom: 6px; font-size: 1.5rem; }
  .sub { color: #64748b; text-align: center; font-size: 0.85rem; margin-bottom: 24px; }
  label { display: block; color: #94a3b8; font-size: 0.85rem; margin-bottom: 6px; }
  input { width: 100%; padding: 11px 14px; background: #0b1120; border: 1px solid #1e293b; border-radius: 6px; color: #f8fafc; margin-bottom: 16px; font-size: 0.95rem; }
  input:focus { outline: none; border-color: #38bdf8; }
  button { width: 100%; padding: 12px; background: #0284c7; border: none; border-radius: 6px; color: #fff; font-weight: 600; font-size: 0.95rem; cursor: pointer; }
  button:hover { background: #0369a1; }
  .err { background: rgba(239,68,68,0.12); border: 1px solid rgba(239,68,68,0.4); color: #fca5a5; padding: 10px 14px; border-radius: 6px; font-size: 0.85rem; margin-bottom: 18px; text-align: center; }
</style>
</head>
<body>
  <div class="box">
    <h2>BDLITE PORTAL</h2>
    <p class="sub">Autenticación de Operadores</p>
    <?php if ($error !== ''): ?>
      <div class="err"><?php echo htmlspecialchars($error); ?></div>
    <?php endif; ?>
    <form method="POST" action="/login.php">
      <label for="username">Usuario</label>
      <input type="text" id="username" name="username" placeholder="usuario" required>
      <label for="password">Contraseña</label>
      <input type="password" id="password" name="password" placeholder="••••••••" required>
      <button type="submit">Iniciar Sesión</button>
    </form>
  </div>
</body>
</html>
