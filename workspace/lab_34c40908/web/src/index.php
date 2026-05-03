<?php
$host = getenv('DB_HOST') ?: 'db';
$user = getenv('DB_USER') ?: 'root';
$pass = getenv('DB_PASS') ?: 'password';
$name = getenv('DB_NAME') ?: 'usersdb';

$conn = mysqli_connect($host, $user, $pass, $name);
if (!$conn) {
    die('Database connection failed: ' . mysqli_connect_error());
}

$search = isset($_GET['search']) ? $_GET['search'] : '';
$query = "SELECT id, username, email FROM users WHERE username LIKE '%" . $search . "%';";
$result = mysqli_query($conn, $query);
?>
<!doctype html>
<html>
<head><meta charset="utf-8"><title>User Search</title></head>
<body>
  <h1>User Search Portal</h1>
  <form method="GET" action="/index.php">
    <input type="text" name="search" placeholder="search username" value="<?php echo htmlspecialchars($search); ?>">
    <button type="submit">Search</button>
  </form>
  <p><strong>Executed query:</strong> <?php echo $query; ?></p>
  <table border="1" cellpadding="6">
    <tr><th>ID</th><th>Username</th><th>Email</th></tr>
    <?php if ($result): ?>
      <?php while($row = mysqli_fetch_assoc($result)): ?>
        <tr>
          <td><?php echo $row['id']; ?></td>
          <td><?php echo $row['username']; ?></td>
          <td><?php echo $row['email']; ?></td>
        </tr>
      <?php endwhile; ?>
    <?php else: ?>
      <tr><td colspan="3">SQL Error: <?php echo mysqli_error($conn); ?></td></tr>
    <?php endif; ?>
  </table>
</body>
</html>