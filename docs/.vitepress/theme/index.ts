import { h } from 'vue'
import { useData, type Theme } from 'vitepress'
import DefaultTheme, { VPHomeFeatures, VPHomeHero } from 'vitepress/theme'
import './style.css'

// VitePress never shows the sidebar on its `home` layout. The home page uses
// the `doc` layout instead, and a page with `hero` frontmatter gets the hero and
// feature cards above its content, outside the prose styles.
const HomeIntro = () =>
  useData().frontmatter.value.hero
    ? h('div', { class: 'home-intro' }, [h(VPHomeHero), h(VPHomeFeatures)])
    : null

export default {
  extends: DefaultTheme,
  Layout: () => h(DefaultTheme.Layout, null, { 'doc-before': () => h(HomeIntro) }),
} satisfies Theme
