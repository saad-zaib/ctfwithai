# NoSQL Injection — Authentication Bypass
CWE-943 | OWASP A03:2021 Injection

## Vulnerable Pattern
```javascript
const user = await db.collection('users').findOne({
    username: req.body.username,
    password: req.body.password
});
if (user) res.json({ flag: user.secret });
```

## Constraints
- JSON body fields MUST be passed directly to MongoDB findOne()
- express.json() MUST parse input (allows objects like {"$gt": ""})
- `{"username": {"$ne": ""}, "password": {"$ne": ""}}` MUST bypass auth
- Flag MUST be in admin's document

## Must NOT
- Validate that fields are strings before querying
- Use mongo-sanitize or express-mongo-sanitize
- Strip $ prefixed keys from request body
- Use Mongoose schema validation that rejects non-string types
