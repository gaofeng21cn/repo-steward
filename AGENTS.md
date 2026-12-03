# Repo Steward Repository Guidelines

Repo Steward pairs a read-only GitHub patrol CLI with a Skill for triage and explicitly authorized maintenance. The Skill owns issue dispositions and reporting.

- Keep real GitHub usernames, local paths, private repository slugs, trust registries, credentials, and audit payloads out of Git. Use the external local configuration.
- Keep `scripts/repo_steward.py` on Python 3.10+ standard library and the `gh` CLI.
- Keep routine patrol read-only. Use evidence of a merged fix or a confirmed duplicate for authorized automated issue closure. Preserve genuine open work.
- Keep maintenance scoped to the approved fix with proportionate verification. Routine patrol and remediation leave target-repository gates and contract locks outside their scope.
- Use English for new public text and the submitter's language for replies. Maintain `README.zh-CN.md` as the Chinese mirror.

Run the offline tests with `python3 -B -m unittest discover -s tests -v`.
