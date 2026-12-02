# Repo Steward Repository Guidelines

This repository implements **Repo Steward**, a privacy-decoupled, zero-dependency Python CLI and Antigravity/Codex workflow skill for autonomous multi-repo GitHub stewardship.

## Repository Rules

- **Zero personal or private data in git**: Never commit real GitHub usernames, local home directories, private repository slugs, collaborator registries, tokens, or live audit payloads. All personal configuration belongs in `~/.config/repo-steward/config.json` (or `$REPO_STEWARD_CONFIG`) outside this repository.
- **Zero third-party runtime dependencies**: Keep `scripts/repo_steward.py` strictly Python 3.10+ standard library + `gh` CLI so it runs reliably in scheduled and sandboxed environments.
- **Proportionate engineering**: Avoid adding speculative byte caps, fragile allowlists, or hard failures without concrete reachable failure modes.
- **Public GitHub text in English**: Keep commits, PRs, issues, code comments, and `README.md` / `SKILL.md` in clear English (`README.zh-CN.md` is the localized Chinese mirror).

## Verification

Run the offline unit test suite and privacy scan before committing or opening a PR:

```bash
python3 -m unittest discover -s tests -v
```
