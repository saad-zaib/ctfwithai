<?php
require_once 'db.php';
$q = isset($_GET['q']) ? $_GET['q'] : '';

$sql = "SELECT id, username FROM users WHERE username LIKE '%$q%'";
$result = $conn->query($sql);
?>
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>User Search Portal</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 30px; }
    input[type=text] { width: 420px; padding: 8px; }
    button { padding: 8px 12px; }
    table { border-collapse: collapse; margin-top: 20px; width: 520px; }
    th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
    th { background: #f5f5f5; }
    .sql { margin-top: 14px; color: #444; font-size: 13px; }
  </style>
</head>
<body>
  <h1>User Search Portal</h1>
  <form method="GET" action="/search.php">
    <input type="text" name="q" value="<?php echo htmlspecialchars($q, ENT_QUOTES, 'UTF-8'); ?>" placeholder="Search usernames...">
    <button type="submit">Search</button>
  </form>

  <div class="sql">Executed query: <code><?php echo htmlspecialchars($sql, ENT_QUOTES, 'UTF-8'); ?></code></div>

  <table>
    <tr><th>ID</th><th>Username</th></tr>
    <?php if ($result): ?>
      <?php while ($row = $result->fetch_assoc()): ?>
        <tr>
          <td><?php echo htmlspecialchars($row['id'], ENT_QUOTES, 'UTF-8'); ?></td>
          <td><?php echo htmlspecialchars($row['username'], ENT_QUOTES, 'UTF-8'); ?></td>
        </tr>
      <?php endwhile; ?>
    <?php else: ?>
      <tr><td colspan="2">Query error: <?php echo htmlspecialchars($conn->error, ENT_QUOTES, 'UTF-8'); ?></td></tr>
    <?php endif; ?>
  </table>
</body>
</html>
