# MPP showcase site

A self-contained static site (`index.html`, no build step) presenting the MCP Provenance
Protocol: abstract, prior-art gap, working principle, measured readings, architecture, and
references.

## Deploy

- **GitHub Pages** — `.github/workflows/pages.yml` publishes this folder on every push to
  `main`. Live at `https://nirbhontop.github.io/mcp-provenance-protocol/` once Pages is set
  to "GitHub Actions".
- **Vercel** — import the repo and set the project's *Root Directory* to `site` (framework
  preset: Other). No build command needed.
- **Local** — open `index.html`, or `python -m http.server` from this folder.

Every metric on the page is produced by `cargo run -p mpp-bench --release`; scope and
limitations are stated beside the numbers.
