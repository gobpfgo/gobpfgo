# gobpfgo documentation site

The manual at <https://gobpfgo.com/>, built with
[Starlight](https://starlight.astro.build/) on Astro. It teaches eBPF with
gobpfgo in three tracks: getting started, with the install, a first
tracepoint program and the process of writing a program of your own; the BPF
fundamentals, the kernel side one topic per chapter; and the API guides, the
Go packages one per guide, with a minimal ring buffer example in full. It
ends with a reference: the API of both base packages, kernel support, the
differences from libbpf and a comparison with the other Go eBPF libraries.

## Build

Node 22.23.4 or newer, which Astro 7 requires; the site is written with
Node 26 and npm 12, and CI builds it with Node 22:

```sh
npm ci
npm run dev      # http://localhost:4321/
npm run build    # static site in dist/
npm run check    # check the links in dist/
npm run preview  # serve dist/
```

`npm run build` must finish with no warnings, and `npm run check` with no
broken link. The check, `scripts/check-links.py`, reads every HTML file in
`dist/` and checks each `href`, `src` and `srcset` that points inside the
site, fragments included: the page or file must exist, and the target page
must have an element with the fragment's id. It needs only Python 3 and
exits nonzero when a link is broken.

CI runs both, and builds and vets [`../examples`](../examples), in
[`docs.yml`](../.github/workflows/docs.yml), on pull requests and pushes to
`main` that change `website/`, `examples/` or the workflow. CI does not
build the BPF objects, which need clang, the libbpf headers and bpftool.

## Layout

```text
astro.config.mjs          site, base, logo, sidebar, redirects
src/content/docs/         the pages; the path is the URL
  index.mdx               landing page
  start/                  Getting started: install, first program, how to write one
  fundamentals/           BPF fundamentals: the kernel side, index.mdx first
  guides/                 API guides: the Go packages, index.mdx first
  reference/              Reference pages, the comparison with other libraries last
src/content/i18n/en.json  Starlight UI string overrides (none yet)
src/assets/brand/         the logo mark in both themes
src/assets/diagrams/      hand-written SVG diagrams
src/components/Figure.astro  a diagram with a caption
src/pages/404.astro       the 404 page
src/styles/custom.css     amber accent and figure styles
scripts/check-links.py    the internal link checker, npm run check
../examples/              the tested code the pages embed
```

## Conventions

### Pages

- A page is `.mdx` when it embeds code from the repository or uses a
  component, and `.md` otherwise.
- The sidebar in `astro.config.mjs` lists every page by slug, in reading
  order. A new page needs a sidebar entry; Starlight fails the build on a
  slug with no page.
- Every chapter ends with a `## Next` section holding a `LinkCard` to the next
  page; a reference page ends with `## Where to go next`. Starlight adds
  previous and next links in the footer from the sidebar order.
- A page that moves keeps its old URL working: add the old path and the new
  one to `redirects` in `astro.config.mjs`. The static build writes the old
  path as a page with a meta refresh to the new one, which the link check
  also reads.
- Internal links are absolute from the site root: `/start/install/`, with the
  trailing slash. The site is served at `https://gobpfgo.com/`, so the root is
  the domain root. Links to repository files use
  `https://github.com/gobpfgo/gobpfgo/blob/main/<path>`.

### Placeholders

Every page in the sidebar is written. A page listed in the sidebar before it
is written still needs a file, since the build fails on a slug with no page:
give it `sidebar.badge` set to `Planned`, `pagefind: false`, a
`:::note[Placeholder]` aside, one sentence on what it will cover, and links
back to written pages. To write it, replace the placeholder's body and
remove the badge and `pagefind: false`; keep the file name so the slug and
the sidebar entry stay.

### Code

- Code shown on a page comes from a file under `examples/` that is built and
  run. Never paste a copy of a tested file into a page.
- Import the file with `?raw` through a relative path from the page, and
  render it with the `Code` component:

  ```mdx
  import { Code } from 'astro-expressive-code/components';
  import goSource from '../../../../../examples/tutorial/step01/main.go?raw';

  <Code code={goSource} lang="go" title="examples/tutorial/step01/main.go" />
  ```

  Pages in `start/`, `fundamentals/`, `guides/` and `reference/` are five
  levels below the repository root. `mark={['text']}` highlights by text,
  which survives line changes.
- Short commands and their output go in fenced blocks. Paste output from a
  real run, and name the kernel when the output depends on it.

### Examples

- `examples/` is its own Go module, `github.com/gobpfgo/gobpfgo/examples`,
  with a `replace` to the repository root, so the root `go test ./...` does
  not build it.
- Each step is a directory `examples/tutorial/stepNN-topic/`, such as
  `step02-tracepoint/`, with a `*.bpf.c` program and a `main.go` that opens
  the object from the current directory. `step01/` predates the topic
  suffix.
  A `.bpf.c` file starts with the SPDX line and then `//go:build ignore`, so
  the Go tool skips it.
- `make` in `examples/` builds every `tutorial/*/*.bpf.c` to a `.bpf.o` next
  to it; the objects are not checked in.
- A CO-RE program includes `"vmlinux.h"` instead of `<linux/bpf.h>`. `make`
  generates `examples/vmlinux.h` from `/sys/kernel/btf/vmlinux` with
  `bpftool`, rebuilds the programs that include it when it changes, and
  passes `-I.` so the include resolves. The header is not checked in.
- [`examples/README.md`](../examples/README.md) has the build and run
  instructions for readers.
- Before a page embeds a step, run: `go build ./...`, `go vet ./...`,
  `gofmt -l .` and `make` in `examples/`, then the step as root from its
  directory with `sudo env PATH="$PATH" go run .`.

### Diagrams

<!-- anchors-ok: #0 #334155 #92400 | CSS colors of the diagram style, not issue numbers -->

- Diagrams are SVG written by hand in `src/assets/diagrams/`, not Mermaid.
- Use `viewBox="0 0 720 H"` with `width="720"`, so the diagram renders 1:1 in
  the content column; `role="img"`, and `<title>` and `<desc>` with ids
  prefixed by the file name, as are marker ids.
- Style: a light card (`#f8fafc`, border `#e2e8f0`, `rx="16"`), dark text
  (`#0f172a`, secondary `#334155`), the system sans-serif stack at 12 to
  15 px, code names in the monospace stack in `#92400e`, rounded boxes, amber
  (`#d97706`) strokes and arrow markers, and `#fef3c7` for highlighted boxes.
  The card stays light in the dark theme.
- Render a diagram with the `Figure` component and a caption:

  ```mdx
  import Figure from '../../../components/Figure.astro';
  import lifecycle from '../../../assets/diagrams/lifecycle.svg';

  <Figure src={lifecycle} alt="What the diagram shows, in words.">
  	The caption.
  </Figure>
  ```

- The prose around a figure repeats every fact the figure carries.
- Check a diagram at its real size before committing:
  `rsvg-convert -w 720 file.svg -o /tmp/file.png`.

### Tone

Direct and explanatory. Define each term at first use and name the actor in
every step: clang, the loader, the kernel, the verifier, your Go program. No
em dashes, no marketing language, no emojis. State only what was checked, and
say on which kernel when it matters.
