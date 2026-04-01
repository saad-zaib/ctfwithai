# Race Condition / TOCTOU
CWE-362 | OWASP A04:2021 Insecure Design

## Vulnerable Pattern
```python
@app.route('/transfer', methods=['POST'])
def transfer():
    balance = db.execute("SELECT balance FROM accounts WHERE id=?", (user_id,)).fetchone()[0]
    if balance >= amount:  # Check
        db.execute("UPDATE accounts SET balance = balance - ?", (amount,))  # Use
        # No atomic operation — race window between check and use
```

## Constraints
- A time gap MUST exist between check and use (TOCTOU)
- Sending concurrent requests MUST exploit the race
- Flag MUST be purchasable/redeemable only when balance is exploited
  via double-spend or race condition
- No database-level locking or atomic operations

## Must NOT
- Use database transactions with proper isolation
- Use SELECT ... FOR UPDATE
- Use atomic compare-and-swap operations
- Implement mutex or application-level locking
