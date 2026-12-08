// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// https://astro.build/config
export default defineConfig({
	site: 'https://gobpfgo.com',
	base: '/',
	// The chapters moved from guide/ and start/ to fundamentals/ and guides/.
	// A static build writes each old path as a page that redirects to the
	// new one with a meta refresh.
	redirects: {
		'/start/what-is-ebpf/': '/fundamentals/what-is-ebpf/',
		'/guide/tracepoints/': '/fundamentals/tracepoints/',
		'/guide/kprobes/': '/fundamentals/kprobes/',
		'/guide/hooks/': '/fundamentals/hooks/',
		'/guide/maps/': '/fundamentals/maps/',
		'/guide/helpers/': '/fundamentals/helpers/',
		'/guide/core-and-btf/': '/fundamentals/core-and-btf/',
		'/guide/buffers/': '/fundamentals/buffers/',
		'/guide/choosing-an-api/': '/guides/choosing-an-api/',
		'/guide/two-layers/': '/guides/two-layers/',
		'/guide/typed/': '/packages/typed/',
		'/guide/state-cache/': '/guides/state-cache/',
		'/guides/stream/': '/packages/stream/',
		'/guides/typed/': '/packages/typed/',
		'/guide/production/': '/guides/production/',
	},
	vite: {
		server: {
			// Pages embed the example sources from ../examples with ?raw
			// imports; let the dev server read the repository.
			fs: { allow: ['..'] },
		},
	},
	integrations: [
		starlight({
			// Social preview: one image for every page, absolute URL.
			head: [
				{ tag: 'meta', attrs: { property: 'og:image', content: 'https://gobpfgo.com/og.png' } },
				{ tag: 'meta', attrs: { property: 'og:image:width', content: '1200' } },
				{ tag: 'meta', attrs: { property: 'og:image:height', content: '630' } },
				{ tag: 'link', attrs: { rel: 'apple-touch-icon', href: '/favicon.png' } },
			],
			title: 'gobpfgo',
			description:
				'A manual for writing eBPF tools in Go with gobpfgo, a pure-Go port of libbpf that loads, attaches and manages programs compiled from C.',
			// One identity: the name in the code face in the header, and the
			// drawn mark wherever there is room for a drawing, on the splash
			// and in the social card.
			favicon: '/favicon.png',
			customCss: ['./src/styles/custom.css'],
			// One theme, Tokyo Night night: the provider pins the attribute and
			// the picker renders nothing.
			components: {
				ThemeProvider: './src/components/ThemeProvider.astro',
				ThemeSelect: './src/components/ThemeSelect.astro',
			},
			// Code blocks use the same scheme by name, so the syntax colours are
			// Tokyo Night's own and not a remap of Starlight's default theme.
			expressiveCode: {
				themes: ['tokyo-night'],
				styleOverrides: {
					borderRadius: '12px',
					borderColor: '#292e42',
					codeBackground: '#16161e',
				},
			},
			// src/pages/404.astro replaces Starlight's default 404 page.
			disable404Route: true,
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/gobpfgo/gobpfgo' }],
			sidebar: [
				{
					label: 'Introduction',
					items: [{ label: 'Overview', slug: 'index' }],
				},
				{
					label: 'Getting started',
					items: [
						'start/install',
						'start/first-program',
						{ label: 'How to write a program', slug: 'start/write-a-program' },
					],
				},
				{
					label: 'BPF fundamentals',
					items: [
						'fundamentals',
						{
							label: 'Concepts',
							items: [
								'fundamentals/what-is-ebpf',
								{ label: 'Objects and lifetime', slug: 'fundamentals/lifecycle' },
								{ label: 'Hooks and context', slug: 'fundamentals/hooks' },
								{ label: 'The verifier', slug: 'fundamentals/verifier' },
								'fundamentals/maps',
								'fundamentals/helpers',
								{ label: 'CO-RE and BTF', slug: 'fundamentals/core-and-btf' },
								'fundamentals/buffers',
							],
						},
						{
							label: 'Walkthroughs',
							items: ['fundamentals/tracepoints', 'fundamentals/kprobes'],
						},
						{
							label: 'Practical',
							items: [
								{ label: 'Choosing a hook', slug: 'practical/choosing-a-hook' },
								{ label: 'Debugging the verifier', slug: 'practical/debugging-the-verifier' },
								{ label: 'Performance', slug: 'practical/performance' },
								{ label: 'Safety and operations', slug: 'practical/safety' },
							],
						},
					],
				},
				{
					label: 'Packages',
					items: [
						'packages',
						{ label: 'libbpf', slug: 'packages/libbpf' },
						{ label: 'bpf', slug: 'packages/bpf' },
						{ label: 'bpf/stream', slug: 'packages/stream' },
						{ label: 'bpf/typed', slug: 'packages/typed' },
					],
				},
				{
					label: 'Guides',
					items: [
						'guides',
						'guides/choosing-an-api',
						'guides/two-layers',
						{ label: 'Ring buffer example', slug: 'guides/ring-buffer-example' },
						'guides/state-cache',
						'guides/production',
					],
				},
				{
					label: 'Reference',
					items: [
						'reference/api',
						'reference/kernel-support',
						'reference/differences',
						{ label: 'Comparison', slug: 'reference/comparison' },
					],
				},
			],
		}),
	],
});
