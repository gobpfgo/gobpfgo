// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// https://astro.build/config
export default defineConfig({
	site: 'https://gobpfgo.com',
	base: '/',
	vite: {
		server: {
			// Pages embed the example sources from ../examples with ?raw
			// imports; let the dev server read the repository.
			fs: { allow: ['..'] },
		},
	},
	integrations: [
		starlight({
			title: 'gobpfgo',
			description:
				'A manual for writing eBPF tools in Go with gobpfgo, a pure-Go port of libbpf that loads, attaches and manages programs compiled from C.',
			logo: { src: './src/assets/chip.png', alt: 'gobpfgo chip logo' },
			favicon: '/favicon.png',
			customCss: ['./src/styles/custom.css'],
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
					items: ['start/what-is-ebpf', 'start/install', 'start/first-program'],
				},
				{
					label: 'Guide',
					items: [
						'guide/two-layers',
						'guide/tracepoints',
						'guide/kprobes',
						'guide/hooks',
						'guide/maps',
						'guide/helpers',
						'guide/core-and-btf',
						'guide/buffers',
						'guide/choosing-an-api',
						'guide/typed',
						'guide/state-cache',
						'guide/production',
					],
				},
				{
					label: 'Reference',
					items: ['reference/api', 'reference/kernel-support', 'reference/differences'],
				},
			],
		}),
	],
});
