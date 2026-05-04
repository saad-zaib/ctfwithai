<?php
error_reporting(E_ALL);
ini_set('display_errors', 1);

$host = getenv('DB_HOST') ?: 'db';
$user = getenv('DB_USER') ?: 'ctfuser';
$pass = getenv('DB_PASS') ?: 'ctfpass';
$name = getenv('DB_NAME') ?: 'ctfdb';

$conn = mysqli_connect($host, $user, $pass, $name);
if (!$conn) {
    die('DB connection failed: ' . mysqli_connect_error());
}

$id = isset($_GET['id']) ? $_GET['id'] : '1';
$query = "SELECT id, username FROM users WHERE id = $id";
$result = mysqli_query($conn, $query);
?>
<!doctype html>
<html>
<head><title>User Lookup</title></head>
<body>
  <h1>User Lookup</h1>
  <form method="GET" action="/index.php">
    <label>User ID:</label>
    <input type="text" name="id" value="<?php echo htmlspecialchars($id); ?>">
    <button type="submit">Search</button>
  </form>

  <h2>Query</h2>
  <pre><?php echo $query; ?></pre>

  <h2>Results</h2>
  <ul>
  <?php
  if ($result) {
      while ($row = mysqli_fetch_assoc($result)) {
          echo '<li>ID: ' . $row['id'] . ' | Username: ' . $row['username'] . '</li>';
      }
  } else {
      echo '<li>SQL Error: ' . mysqli_error($conn) . '</li>';
  }
  ?>
  </ul>
</body>
</html>
