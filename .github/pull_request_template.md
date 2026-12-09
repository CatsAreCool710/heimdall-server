## What and why



## Checklist

- [ ] Targets `dev` (only releases go to `main`)
- [ ] Commit messages are Conventional Commits
- [ ] `scripts/check.sh` passes (the pre-push hook runs it)
- [ ] README and docs updated if behaviour changed
- [ ] Schema changes are a new migration, never an edit to a released one
- [ ] Nothing new lets the server, or its logs, learn what is said or read anyone's lists or keys
