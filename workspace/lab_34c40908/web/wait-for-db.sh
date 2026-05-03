#!/bin/sh
set -eu
host="${DB_HOST:-db}"
user="${DB_USER:-root}"
pass="${DB_PASS:-password}"
name="${DB_NAME:-usersdb}"

for i in $(seq 1 60); do
  php -r '$h=getenv("DB_HOST")?:"db";$u=getenv("DB_USER")?:"root";$p=getenv("DB_PASS")?:"password";$d=getenv("DB_NAME")?:"usersdb";$c=@mysqli_connect($h,$u,$p,$d); if($c){mysqli_close($c); exit(0);} exit(1);' && break
  echo "Waiting for MySQL at ${host}... (${i}/60)"
  sleep 2
done

exec apache2-foreground
