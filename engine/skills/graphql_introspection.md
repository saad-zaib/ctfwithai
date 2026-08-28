# GraphQL Introspection / Injection
CWE-200 | OWASP A05:2021 Security Misconfiguration

## Vulnerable Pattern
```javascript
const schema = buildSchema(`
    type Query {
        user(id: ID!): User
        flag: String  # Hidden but discoverable via introspection
    }
`);
// Introspection enabled (default in most GraphQL libs)
app.use('/graphql', graphqlHTTP({ schema, graphiql: true }));
```

## Constraints
- GraphQL introspection MUST be enabled
- A hidden query/field containing the flag MUST exist
- `{ __schema { types { name fields { name } } } }` MUST reveal all types/fields
- The flag field MUST require specific arguments or auth discoverable via introspection
- GraphiQL interface SHOULD be enabled for easier exploitation

## Must NOT
- Disable introspection
- Require authentication for introspection queries
- Hide sensitive fields from the schema
- Use query depth limiting or complexity analysis
