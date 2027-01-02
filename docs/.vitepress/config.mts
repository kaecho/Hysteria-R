import { defineConfig, type DefaultTheme } from 'vitepress'

const REPO = 'https://github.com/kaecho/Hysteria-R'
const SITE_URL = 'https://kaecho.github.io/Hysteria-R/'
const BASE = '/Hysteria-R/'
const CHANGELOG = `${REPO}/blob/main/CHANGELOG.md`

type Lang = 'en' | 'zh'

interface LinkItem {
  en: string
  zh: string
  path: string
}

const gettingStarted: LinkItem[] = [
  { en: 'Installation', zh: '安装', path: 'getting-started/installation' },
  { en: 'Quick start', zh: '快速开始', path: 'getting-started/quick-start' },
  { en: 'Examples', zh: '示例配置', path: 'getting-started/examples' },
  { en: 'Deploy a server', zh: '部署服务端', path: 'getting-started/server-deployment' },
  { en: 'Set up a client', zh: '配置客户端', path: 'getting-started/client-setup' },
]

const advanced: LinkItem[] = [
  { en: 'Configuration', zh: '配置说明', path: 'reference/configuration' },
  { en: 'ACL, outbounds, DNS & sniffing', zh: 'ACL、出站、DNS 与嗅探', path: 'guides/acl' },
  { en: 'GeoIP & GeoSite', zh: 'GeoIP 与 GeoSite', path: 'guides/geoip' },
  { en: 'Port hopping & port ranges', zh: '端口跳跃与端口段', path: 'guides/port-hopping' },
  { en: 'TUN mode', zh: 'TUN 模式', path: 'guides/tun' },
  { en: 'Transparent proxy', zh: '透明代理', path: 'guides/transparent' },
  { en: 'TLS & SNI Guard', zh: 'TLS 与 SNI Guard', path: 'guides/tls' },
  { en: 'ACME certificates', zh: 'ACME 自动证书', path: 'guides/acme' },
  { en: 'Masquerade & HTTP/HTTPS listeners', zh: 'Masquerade 与 HTTP/HTTPS 监听', path: 'guides/masq' },
  { en: 'ECH', zh: 'ECH', path: 'guides/ech' },
  { en: 'Realms', zh: 'Realms', path: 'guides/realm' },
  { en: 'ChromeParrot', zh: 'ChromeParrot', path: 'guides/chrome-parrot' },
  { en: 'Gecko obfuscation', zh: 'Gecko 混淆', path: 'guides/gecko' },
  { en: 'Mimic', zh: 'Mimic', path: 'guides/mimic' },
  { en: 'BBR & Brutal', zh: 'BBR 与 Brutal', path: 'guides/bbr' },
  { en: 'Network & socket options', zh: '传输、Socket 选项与认证', path: 'guides/network-options' },
]

const reference: LinkItem[] = [
  { en: 'CLI reference', zh: 'CLI 命令', path: 'reference/cli' },
  { en: 'Library API', zh: '库接口', path: 'reference/library' },
  { en: 'Limitations & differences', zh: '限制与未实现', path: 'reference/limitations' },
  { en: 'Compatibility & test records', zh: '兼容性与测试记录', path: 'reference/compatibility' },
  { en: 'Development & release', zh: '开发、测试与发布', path: 'reference/development' },
  { en: 'Feasibility study (historical)', zh: '可行性调查（历史）', path: 'reference/feasibility' },
]

function buildSidebar(prefix: string, lang: Lang): DefaultTheme.SidebarMulti {
  const section = (text: string, items: LinkItem[]): DefaultTheme.SidebarItem => ({
    text,
    collapsed: false,
    items: items.map((item) => ({
      text: item[lang],
      link: `${prefix}/${item.path}`,
    })),
  })

  const sidebar: DefaultTheme.SidebarItem[] = [
    section(lang === 'en' ? 'Getting Started' : '快速开始', gettingStarted),
    section(lang === 'en' ? 'Advanced' : '进阶', advanced),
    section(lang === 'en' ? 'Reference' : '参考文档', reference),
  ]

  return {
    [`${prefix}/getting-started/`]: sidebar,
    [`${prefix}/guides/`]: sidebar,
    [`${prefix}/reference/`]: sidebar,
  }
}

const enNav: DefaultTheme.NavItem[] = [
  { text: 'Home', link: '/' },
  {
    text: 'Docs',
    link: '/getting-started/installation',
    activeMatch: '^/(getting-started|guides|reference)/',
  },
  { text: 'Changelog', link: CHANGELOG },
]

const zhNav: DefaultTheme.NavItem[] = [
  { text: '首页', link: '/zh/' },
  {
    text: '文档',
    link: '/zh/getting-started/installation',
    activeMatch: '^/zh/(getting-started|guides|reference)/',
  },
  { text: '更新日志', link: CHANGELOG },
]

const search: DefaultTheme.Config['search'] = {
  provider: 'local',
  options: {
    detailedView: true,
    locales: {
      zh: {
        translations: {
          button: {
            buttonText: '搜索文档',
            buttonAriaLabel: '搜索文档',
          },
          modal: {
            displayDetails: '显示详细列表',
            resetButtonTitle: '清除搜索',
            backButtonTitle: '关闭搜索',
            noResultsText: '没有找到结果',
            footer: {
              selectText: '选择',
              selectKeyAriaLabel: '回车',
              navigateText: '切换',
              navigateUpKeyAriaLabel: '上箭头',
              navigateDownKeyAriaLabel: '下箭头',
              closeText: '关闭',
              closeKeyAriaLabel: '退出',
            },
          },
        },
      },
    },
  },
}

const enTheme: DefaultTheme.Config = {
  logo: '/logo.svg',
  siteTitle: 'Hysteria-R',
  nav: enNav,
  sidebar: buildSidebar('', 'en'),
  socialLinks: [{ icon: 'github', link: REPO }],
  search,
  externalLinkIcon: true,
  editLink: {
    pattern: `${REPO}/edit/main/docs/:path`,
    text: 'Edit this page on GitHub',
  },
  outline: { level: [2, 3], label: 'On this page' },
  docFooter: { prev: 'Previous page', next: 'Next page' },
  lastUpdated: {
    text: 'Last updated',
    formatOptions: { dateStyle: 'medium' },
  },
  footer: {
    message: 'Independent Rust implementation of Hysteria 2.',
    copyright: 'Upstream license notice: LICENSE.upstream.md',
  },
  darkModeSwitchLabel: 'Appearance',
  lightModeSwitchTitle: 'Switch to light theme',
  darkModeSwitchTitle: 'Switch to dark theme',
  sidebarMenuLabel: 'Menu',
  returnToTopLabel: 'Return to top',
  langMenuLabel: 'Change language',
  skipToContentLabel: 'Skip to content',
  notFound: {
    title: 'Page not found',
    quote: 'The page you are looking for does not exist or has been moved.',
    linkLabel: 'Go to home',
    linkText: 'Take me home',
    code: '404',
  },
}

const zhTheme: DefaultTheme.Config = {
  ...enTheme,
  nav: zhNav,
  sidebar: buildSidebar('/zh', 'zh'),
  editLink: {
    pattern: `${REPO}/edit/main/docs/:path`,
    text: '在 GitHub 上编辑此页',
  },
  outline: { level: [2, 3], label: '本页目录' },
  docFooter: { prev: '上一页', next: '下一页' },
  lastUpdated: {
    text: '最后更新',
    formatOptions: { dateStyle: 'medium' },
  },
  footer: {
    message: '独立实现的 Hysteria 2 Rust 版本。',
    copyright: '上游许可声明：LICENSE.upstream.md',
  },
  darkModeSwitchLabel: '外观',
  lightModeSwitchTitle: '切换到浅色模式',
  darkModeSwitchTitle: '切换到深色模式',
  sidebarMenuLabel: '菜单',
  returnToTopLabel: '返回顶部',
  langMenuLabel: '切换语言',
  skipToContentLabel: '跳到主要内容',
  notFound: {
    title: '页面未找到',
    quote: '你访问的页面不存在，或者已经被移动。',
    linkLabel: '返回首页',
    linkText: '返回首页',
    code: '404',
  },
}

export default defineConfig({
  base: BASE,
  title: 'Hysteria-R',
  titleTemplate: ':title | Hysteria-R',
  description:
    'Independent Rust implementation of Hysteria 2 — client, server, and library. Protocol-compatible with Hysteria v2.14.2.',
  lang: 'en-US',
  cleanUrls: true,
  lastUpdated: true,
  sitemap: { hostname: SITE_URL },
  themeConfig: enTheme,
  head: [
    ['meta', { name: 'theme-color', content: '#4f46e5' }],
    ['meta', { name: 'author', content: 'kaecho' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:site_name', content: 'Hysteria-R' }],
  ],
  transformHead({ siteConfig, title, description }) {
    const base = siteConfig.base ?? BASE
    const head: [string, Record<string, string>][] = [
      ['link', { rel: 'icon', type: 'image/svg+xml', href: `${base}logo.svg` }],
      ['link', { rel: 'apple-touch-icon', href: `${base}logo.svg` }],
    ]
    if (title) head.push(['meta', { property: 'og:title', content: title }])
    if (description) head.push(['meta', { property: 'og:description', content: description }])
    return head
  },
  markdown: {
    lineNumbers: false,
    image: { lazyLoading: true },
    container: {
      tipLabel: 'Tip',
      infoLabel: 'Info',
      warningLabel: 'Warning',
      dangerLabel: 'Danger',
      detailsLabel: 'Details',
    },
  },
  locales: {
    root: {
      label: 'English',
      lang: 'en-US',
      title: 'Hysteria-R',
      description:
        'Independent Rust implementation of Hysteria 2 — client, server, and library. Protocol-compatible with Hysteria v2.14.2.',
      themeConfig: enTheme,
    },
    zh: {
      label: '简体中文',
      lang: 'zh-CN',
      link: '/zh/',
      title: 'Hysteria-R',
      description:
        '独立实现的 Hysteria 2 Rust 版本：客户端、服务端与库，协议兼容官方 Hysteria v2.14.2。',
      themeConfig: zhTheme,
    },
  },
})
