# Insecure Deserialization
CWE-502 | OWASP A08:2021 Software and Data Integrity

## Vulnerable Pattern
```python
import pickle, base64
data = base64.b64decode(request.form.get('data'))
obj = pickle.loads(data)  # Arbitrary code execution
```

## Constraints
- User-supplied serialized data MUST be deserialized without validation
- Crafted payload MUST achieve remote code execution
- Flag MUST be in `/flag.txt`, readable via RCE through deserialization
- Python: pickle.loads, yaml.load (unsafe), or marshal
- Node.js: node-serialize, js-yaml (unsafe load)

## Must NOT
- Validate or whitelist deserialized types
- Use safe loaders (yaml.safe_load, JSON)
- Signature verification on serialized data
- Sandbox the deserialization
