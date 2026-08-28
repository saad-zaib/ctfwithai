# Prototype Pollution
CWE-1321 | OWASP A03:2021 Injection

## Vulnerable Pattern
```javascript
function merge(target, source) {
    for (const key in source) {
        if (typeof source[key] === 'object') {
            target[key] = merge(target[key] || {}, source[key]);
        } else {
            target[key] = source[key];
        }
    }
    return target;
}
// User input merged without __proto__ check
merge(config, req.body);
```

## Constraints
- A recursive merge/deep-assign MUST exist without __proto__ check
- `{"__proto__": {"isAdmin": true}}` MUST pollute Object.prototype
- Polluted property MUST grant access to admin endpoint with flag
- Flag returned when isAdmin/role check passes via polluted prototype

## Must NOT
- Check for __proto__, constructor, or prototype keys
- Use Object.create(null) for targets
- Use safe merge libraries (lodash >=4.17.12 with fix)
- Freeze Object.prototype
