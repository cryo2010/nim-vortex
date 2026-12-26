import { defineConfig } from 'vitepress'

const repo = 'https://github.com/cryo2010/nim-vortex'
// A project site is served from https://<owner>.github.io/<repo>/, so every
// asset and link needs the repo name as its base. Set this to '/' (and update
// the sitemap hostname) if the site moves to a custom domain.
const base = '/nim-vortex/'

export default defineConfig({
  title: 'vortex',
  description:
    'A fast HTTP/1.1-3 server for Nim, with TLS, streaming, SSE and WebSockets.',
  lang: 'en-US',
  base,
  head: [['link', { rel: 'icon', type: 'image/svg+xml', href: `${base}favicon.svg` }]],
  cleanUrls: true,
  lastUpdated: true,
  // Internal design record, not user documentation.
  srcExclude: ['ngtcp2-migration.md'],
  sitemap: { hostname: `https://cryo2010.github.io${base}` },

  themeConfig: {
    nav: [
      { text: 'Guide', link: '/guide/introduction', activeMatch: '/guide/' },
      { text: 'Examples', link: `${repo}/tree/main/examples` },
      { text: 'Benchmarks', link: `${repo}/blob/main/BENCHMARKS.md` },
      { text: 'Changelog', link: `${repo}/blob/main/CHANGELOG.md` },
    ],
    sidebar: [
      {
        text: 'Getting started',
        items: [
          { text: 'Introduction', link: '/guide/introduction' },
          { text: 'Installation', link: '/guide/installation' },
          { text: 'Quick start', link: '/guide/quick-start' },
          { text: 'Choosing a server', link: '/guide/choosing-a-server' },
          { text: 'Build flags', link: '/guide/build-flags' },
        ],
      },
      {
        text: 'Handling requests',
        items: [
          { text: 'Handlers', link: '/guide/handlers' },
          { text: 'Requests', link: '/guide/requests' },
          { text: 'Responses', link: '/guide/responses' },
          { text: 'Cookies', link: '/guide/cookies' },
          { text: 'Middleware', link: '/guide/middleware' },
          { text: 'Routing', link: '/guide/routing' },
          { text: 'Static files', link: '/guide/static-files' },
        ],
      },
      {
        text: 'Real time and streaming',
        items: [
          { text: 'Streaming', link: '/guide/streaming' },
          { text: 'Server-Sent Events', link: '/guide/server-sent-events' },
          { text: 'WebSockets', link: '/guide/websockets' },
        ],
      },
      {
        text: 'Configuration',
        items: [
          { text: 'Server config', link: '/guide/configuration' },
          { text: 'Server lifecycle', link: '/guide/lifecycle' },
          { text: 'TLS', link: '/guide/tls' },
          { text: 'Compression', link: '/guide/compression' },
          { text: 'Request size limits', link: '/guide/limits' },
          { text: 'Security', link: '/guide/security' },
          { text: 'Observability', link: '/guide/observability' },
        ],
      },
    ],
    outline: [2, 3],
    search: { provider: 'local' },
    socialLinks: [{ icon: 'github', link: repo }],
    editLink: {
      pattern: `${repo}/edit/main/docs/:path`,
      text: 'Edit this page on GitHub',
    },
    footer: { message: 'Released under the MIT License.' },
  },
})
