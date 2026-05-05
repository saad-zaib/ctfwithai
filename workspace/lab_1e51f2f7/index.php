<?php
error_reporting(E_ALL);
ini_set('display_errors', 1);
mysqli_report(MYSQLI_REPORT_OFF);

$host = getenv('DB_HOST') ?: 'db';
$user = getenv('DB_USER') ?: 'ctfuser';
$pass = getenv('DB_PASS') ?: 'ctfpass';
$db   = getenv('DB_NAME') ?: 'ctfdb';

$conn = mysqli_connect($host, $user, $pass, $db);
if (!$conn) {
    die('Database connection failed: ' . mysqli_connect_error());
}

$search = isset($_GET['user']) ? $_GET['user'] : '';
?>
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Northstar Employee Directory</title>
  <style>
    body { margin: 0; font-family: Inter, Arial, sans-serif; background: #0f0f1a; color: #fff; }
    .nav { background: #151528; padding: 16px 28px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #2a2a40; }
    .brand { font-weight: 700; letter-spacing: .4px; }
    .links a { color: #c4b5fd; text-decoration: none; margin-left: 16px; font-size: 14px; }
    .container { max-width: 900px; margin: 40px auto; padding: 0 20px; }
    .card { background: #1e1e2e; border-radius: 12px; padding: 24px; box-shadow: 0 10px 24px rgba(0,0,0,.25); }
    h1 { margin-top: 0; font-size: 28px; }
    p { color: #d4d4e8; }
    label { display:block; margin-bottom:8px; font-size:14px; color:#ddd6fe; }
    .row { display:flex; gap:10px; }
    input { flex:1; padding: 11px 12px; border:1px solid #3d3d5c; border-radius:8px; background:#111122; color:#fff; }
    input::placeholder { color:#8f8fa9; }
    button { background:#7c3aed; color:#fff; border:0; border-radius:8px; padding: 11px 16px; cursor:pointer; font-weight:600; }
    button:hover { background:#6d28d9; }
    table { width:100%; border-collapse: collapse; margin-top:20px; overflow:hidden; border-radius:10px; }
    th, td { text-align:left; padding:12px; border-bottom:1px solid #2f2f45; }
    th { background:#25253a; color:#ddd6fe; }
    tr:hover td { background:#232338; }
    .msg { margin-top:16px; padding:12px; border-radius:8px; background:#2a1f4a; color:#ddd6fe; }
    .err { background:#4a1f2a; color:#ffd1dc; }
  </style>
</head>
<body>
  <div class="nav">
    <div class="brand">Northstar HR Portal</div>
    <div class="links">
      <a href="/">Directory</a>
      <a href="#">Teams</a>
      <a href="#">Benefits</a>
    </div>
  </div>

  <div class="container">
    <div class="card">
      <h1>Employee Directory Search</h1>
      <p>Search the directory by username to quickly locate employee profiles.</p>
      <form method="GET" action="/">
        <label for="user">Username</label>
        <div class="row">
          <input id="user" type="text" name="user" value="<?php echo htmlspecialchars($search); ?>" placeholder="Enter username" />
          <button type="submit">Search</button>
        </div>
      </form>

<?php
if ($search !== '') {
    $query = "SELECT id, username FROM users WHERE username = '$search'";
    $result = mysqli_query($conn, $query);

    if ($result) {
        echo "<table><tr><th>ID</th><th>Username</th></tr>";
        while ($row = mysqli_fetch_assoc($result)) {
            echo "<tr><td>" . htmlspecialchars($row['id']) . "</td><td>" . htmlspecialchars($row['username']) . "</td></tr>";
        }
        echo "</table>";
    } else {
        echo "<div class='msg err'>We couldn't process that directory lookup right now.</div>";
    }
}

mysqli_close($conn);
?>
    </div>
  </div>
</body>
</html>
