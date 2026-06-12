# Password Strength Analyzer

Simple CLI tool to evaluate password strength, suggest stronger passwords,
and optionally prevent reuse by storing hashed passwords in a local SQLite DB.

Usage examples:

- Analyze a password:

```
python analyzer.py analyze "P@ssw0rd123"
```

- Suggest a password:

```
python analyzer.py suggest --type random --length 20
```

- Initialize DB and store/check reuse:

```
python analyzer.py db-init ./data/passwords.db
python analyzer.py db-store ./data/passwords.db "P@ssw0rd123"
python analyzer.py db-check ./data/passwords.db "P@ssw0rd123"
```

Notes:
- This is an educational example illustrating password heuristics and basic
  cryptographic hashing for reuse detection. For production use, integrate
  with a hardened secrets manager and follow up-to-date best practices.
