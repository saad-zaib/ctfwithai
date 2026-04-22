<?php
// VULNERABLE: LFI (Local File Inclusion)
$page = $_GET['page'] ?? 'home.php';
include($page);
?>
<!DOCTYPE html>
<html>
<head>
    <title>Simple Website</title>
    <style>
        body { background: #1a1a2e; color: #f8f8f2; font-family: Arial, sans-serif; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; background: #2d2d3f; border-radius: 8px; }
        a { color: #5f819d; text-decoration: none; margin: 0 10px; }
        a:hover { text-decoration: underline; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Welcome to Our Website</h1>
        <p>Choose a page:</p>
        <a href="?page=home.php">Home</a> | 
        <a href="?page=about.php">About</a> | 
        <a href="?page=contact.php">Contact</a>
    </div>
</body>
</html>