# OS Command Injection
CWE-78 | OWASP A03:2021 Injection

## Vulnerable Pattern
```python
host = request.form.get('host')
output = os.popen(f"ping -c 1 {host}").read()
```

## Constraints
- User input MUST be interpolated into a shell command
- `; cat /flag.txt` MUST execute and return the flag
- shell=True or os.popen/os.system MUST be used
- `/flag.txt` MUST exist in the container with the flag value

## Must NOT
- subprocess with list args: subprocess.run(["cmd", "arg"])
- shlex.quote() or any shell escaping
- Input validation or character filtering
