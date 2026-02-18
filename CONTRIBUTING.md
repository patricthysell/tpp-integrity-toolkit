# 📄 CONTRIBUTING.md

## Contributing Guidelines

This document describes how to work with the codebase, branching strategy, Pull Requests, commit rules, quality requirements, and the spec-driven development workflow.

## 🧭 Git Workflow

All development must happen in feature branches — never directly in `main`.

### 1. Update your local main branch

```sh
git checkout main
git pull
````

### 2. Create a new branch

Branch names should be descriptive and follow this format:

* `feature/<name>`
* `fix/<name>`
* `chore/<name>`
* `refactor/<name>`
* `docs/<name>`

Example:

```sh
git checkout -b feature/add-config-loader
```

### 3. Work in your branch

Commit frequently and keep commits small and focused.

### 4. Push your branch

```sh
git push -u origin feature/add-config-loader
```

### 5. Open a Pull Request

All changes must be submitted through a PR targeting `main`.

Include:

* clear description of the change
* linked Issue (if applicable)
* checklist (formatting, tests, linting)

***

## 🗂 Branch Structure

| Branch Type  | Purpose                                    |
| ------------ | ------------------------------------------ |
| `main`       | Stable, production-ready code              |
| `feature/*`  | New features                               |
| `fix/*`      | Bug fixes                                  |
| `chore/*`    | Maintenance tasks                          |
| `refactor/*` | Code improvements without behavior changes |
| `docs/*`     | Adding new docs or changing content        |

***

## 🧪 Build, Formatting, and Testing

### Format the code

```sh
cargo fmt
```

### Run Clippy with strict warnings

```sh
cargo clippy --all-targets --all-features -- -D warnings
```

### Run the test suite

```sh
cargo test
```

All of the above must pass before submitting a PR.

***

## 🧬 Spec-Driven Development Requirements

This project uses a spec-driven workflow.  
Specification files **are part of the source code** and must be versioned.

### Files that must be committed

* `spec/*.md`
* `spec/*.yaml`
* `spec/*.json`
* `architecture.md`
* `boundaries.md`
* `ai_instructions/`

These define the system’s architecture, domain boundaries, and AI generation rules.

### Files that must *not* be committed

* cache files
* AI embeddings
* temporary prompt-history files
* auto-generated intermediate artifacts

These should be listed in `.gitignore`.

Whenever functionality changes, the specification must be updated accordingly.

***

## 🧩 Commit Rules

This project uses **Conventional Commits**:

Examples:

```text
feat: add configuration loader
fix: correct overflow in parser
chore: update dependencies
refactor: clean up signer module
docs: update API specification
```

Guidelines:

* keep messages short and clear
* describe *why*, not only *what*
* one logical change per commit

***

## 🛡 Code Quality Requirements

All contributions must follow these rules:

* No new warnings (Clippy warnings are treated as errors)
* Deterministic and reproducible behavior
* Code must follow Rust best practices
* Unit tests must be provided for any behavior changes
* Documentation must be updated
* Specs must be updated when functionality changes
* No leftover debug code

***

## 🔁 Pull Request Requirements

A PR must:

* pass the full CI pipeline
* be reviewed (or self-reviewed if you are the only contributor)
* include relevant spec/documentation updates
* avoid large, mixed changes (small PRs are preferred)

### Recommended PR checklist

* [ ] Code formatted (`cargo fmt`)
* [ ] Linter passes (`cargo clippy`)
* [ ] All tests pass (`cargo test`)
* [ ] Specifications updated if required
* [ ] No debug or temporary code remains
* [ ] Clear description provided in the PR

***

## 🧰 Development Environment

This project uses:

* **Rust stable**
* **Cargo**
* **GitHub Actions** (CI)
* Spec-driven AI development workflow (Copilot, Models, etc.)

Environment setup instructions are available in `README.md`.

***

## 📬 Questions?

If you have any questions, please open an Issue or start a discussion on GitHub.

We welcome all constructive contributions!
