"""Markdown shipped in the source and desktop archives, even outside a Git checkout."""

GUIDES = (
    "README.md",
    "README.en.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/architecture.md",
    "docs/catalog.md",
    "docs/editors.md",
    "docs/engines.md",
    "docs/first-check.md",
    "docs/formats.md",
    "docs/install.md",
    "docs/integrate.md",
    "docs/testing.md",
)
SKILL = "integrations/skills/security-diff/SKILL.md"
VSCODE_README = "integrations/vscode/README.md"
SOURCE_DOCS = (*GUIDES, SKILL, VSCODE_README)
DESKTOP_DOCS = (*GUIDES, SKILL)
