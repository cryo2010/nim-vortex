// `vitepress build` fails on links to missing pages but ignores #anchors, so
// check those in the built HTML. Run by `npm run build`.
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const dist = fileURLToPath(new URL('../.vitepress/dist/', import.meta.url))
const origin = 'https://docs.invalid'
const files = readdirSync(dist, { recursive: true }).filter((f) => f.endsWith('.html'))

const home = readFileSync(join(dist, 'index.html'), 'utf8')
const base = home.match(/(?:src|href)="([^"]*\/)assets\//)?.[1]
if (!base) throw new Error('could not determine the site base from index.html')

const pages = new Map()
for (const file of files) {
  const html = readFileSync(join(dist, file), 'utf8')
  const path = file.replaceAll('\\', '/').replace(/(^|\/)index\.html$/, '$1').replace(/\.html$/, '')
  pages.set(base + path, {
    ids: new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])),
    links: [...html.matchAll(/<a\b[^>]*?\shref="([^"]*#[^"]*)"/g)].map((m) => m[1]),
  })
}

let checked = 0
const broken = new Set()
for (const [page, { links }] of pages) {
  for (const link of links) {
    const url = new URL(link.replaceAll('&amp;', '&'), origin + page)
    if (url.origin !== origin || url.hash.length < 2) continue
    checked++
    if (!pages.get(url.pathname)?.ids.has(decodeURIComponent(url.hash.slice(1)))) {
      broken.add(`${page} -> ${link}`)
    }
  }
}

if (checked === 0) broken.add('no anchor links found: the link pattern no longer matches')
if (broken.size > 0) {
  console.error(`broken anchors:\n  ${[...broken].join('\n  ')}`)
  process.exit(1)
}
console.log(`checked ${checked} anchor links in ${pages.size} pages`)
