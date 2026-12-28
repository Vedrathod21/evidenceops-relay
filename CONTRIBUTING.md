# Contributing

1. **Preserve Integrity**: Do not modify historical evidence bytes, chain hashing rules, or canonical JSON serialization without a documented migration strategy.
2. **Add Tests**: Every new backend module, security safeguard, or collector plugin requires automated coverage in `tests/core.test.ts`.
3. **Verify Before Merge**:
   ```bash
   npm test
   npm run lint
   npm run build
   ```
4. **Honest Documentation**: Never document planned or simulated capabilities as live production infrastructure. Update `CHANGELOG.md` and `API.md` when behavior changes.
5. **Zero Secret Leaks**: Never commit private keys, credentials, or `.env` files.
