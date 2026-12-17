# Contributing to GridShield

Thank you for your interest in contributing! This is an educational project — contributions that improve security, documentation, or demo clarity are especially welcome.

## Getting Started

1. Fork the repository on GitHub.
2. Create a branch: `git checkout -b feat/your-feature-name` or `fix/issue-description`.
3. Make changes following the guidelines below.
4. Run tests: `pytest -q` (all must pass).
5. Commit using [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`, `refactor:`.
6. Push and open a Pull Request against `main`.

## Code Standards

- **Python 3.11+**, PEP 8 style.
- All new functions must have a docstring explaining purpose and security rationale where relevant.
- No new hardcoded secrets, credentials, or connection strings.
- Parameterised SQL only — never `f"... {user_input} ..."` in queries.
- Input validation on any new endpoint that accepts user data.

## Testing Requirements

- New backend logic must include unit tests in `tests/`.
- New API endpoints must include integration tests in `tests/test_api.py`.
- Edge cases (empty input, oversized input, type mismatches) must be covered.

## Scope Guidelines

Before adding a large feature, open a GitHub Discussion first to align on scope. This keeps the project maintainable as a demo reference rather than a production system.

## Code of Conduct

Be respectful and constructive. Security research discussions are welcome; requests to assist with unauthorized access are not.
