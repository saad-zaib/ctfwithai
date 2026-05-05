<?php
error_reporting(E_ALL);
ini_set('display_errors', 1);

$host = getenv('DB_HOST') ?: 'db';
$user = getenv('DB_USER') ?: 'ctfuser';
$pass = getenv('DB_PASS') ?: 'ctfpass';
$db   = getenv('DB_NAME') ?: 'vulnlab';

$conn = new mysqli($host, $user, $pass, $db);
if ($conn->connect_error) {
    die('Database connection failed: ' . $conn->connect_error);
}

$id = isset($_GET['id']) ? $_GET['id'] : '1';

$sql = "SELECT username, email FROM users WHERE id = $id";
$result = $conn->query($sql);
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Nimbus People Directory</title>
  <style>
    body { margin:0; font-family: Arial, sans-serif; background:#0f0f1a; color:#fff; }
    .nav { background:#151528; padding:14px 24px; border-bottom:1px solid #2a2a44; }
    .nav a { color:#fff; text-decoration:none; margin-right:18px; }
    .nav .brand { color:#7c3aed; font-weight:700; margin-right:24px; }
    .wrap { max-width:900px; margin:30px auto; padding:0 16px; }
    .card { background:#1e1e2e; border:1px solid #2b2b45; border-radius:12px; padding:20px; }
    label { display:block; margin-bottom:8px; color:#d8d8e8; }
    input { width:100%; box-sizing:border-box; padding:10px 12px; border-radius:8px; border:1px solid #35355a; background:#121224; color:#fff; }
    button { margin-top:12px; background:#7c3aed; color:#fff; border:none; padding:10px 16px; border-radius:8px; cursor:pointer; }
    table { width:100%; border-collapse:collapse; margin-top:18px; }
    th, td { border:1px solid #343456; padding:10px; text-align:left; }
    th { background:#262640; }
    .msg { margin-top:14px; padding:10px; border-radius:8px; background:#16162a; border:1px solid #2f2f50; color:#cfcfe8; }
  </style>
</head>
<body>
  <div class="nav">
    <span class="brand">Nimbus HR</span>
    <a href="/">Directory</a>
    <a href="#">Teams</a>
    <a href="#">Help Center</a>
  </div>

  <div class="wrap">
    <div class="card">
      <h1 style="margin-top:0;">Employee Directory</h1>
      <p style="color:#bdbdd8;">Look up public profile information for employees.</p>
      <form method="get" action="/">
        <label for="id">Employee ID</label>
        <input id="id" name="id" placeholder="e.g. 1" value="<?php echo htmlspecialchars($id, ENT_QUOTES, 'UTF-8'); ?>">
        <button type="submit">Search Directory</button>
      </form>

      <div class="msg">Showing matching records for the requested employee ID.</div>

      <table>
        <tr><th>Username</th><th>Email</th></tr>
        <?php if ($result): ?>
          <?php while($row = $result->fetch_assoc()): ?>
            <tr>
              <td><?php echo htmlspecialchars($row['username'], ENT_QUOTES, 'UTF-8'); ?></td>
              <td><?php echo htmlspecialchars($row['email'], ENT_QUOTES, 'UTF-8'); ?></td>
            </tr>
          <?php endwhile; ?>
        <?php else: ?>
          <tr><td colspan="2">No records found.</td></tr>
        <?php endif; ?>
      </table>
    </div>
  </div>
</body>
</html>