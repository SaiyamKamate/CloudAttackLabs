import { useSyncExternalStore } from 'react'

// Light and dark mode. The preference is 'system' until the user chooses; it is
// kept in localStorage and applied as data-theme on <html>, which switches the
// tokens in styles/tokens.css. index.html applies it once before the first
// paint with the same key and rules, so a reload never flashes the other theme.

const THEME_KEY = 'cal.theme'
const PREFERENCES = ['light', 'dark', 'system']

const systemDark = window.matchMedia('(prefers-color-scheme: dark)')
const listeners = new Set()
let preference = read()

function read() {
  try {
    const stored = localStorage.getItem(THEME_KEY)
    return PREFERENCES.includes(stored) ? stored : 'system'
  } catch {
    return 'system' // storage unavailable
  }
}

function resolve(value) {
  if (value !== 'system') return value
  return systemDark.matches ? 'dark' : 'light'
}

function apply() {
  document.documentElement.dataset.theme = resolve(preference)
  listeners.forEach((listener) => listener())
}

export function setTheme(value) {
  preference = value
  try { localStorage.setItem(THEME_KEY, value) } catch { /* kept in memory only */ }
  apply()
}

// The operating system's theme changed, or the user chose one in another tab.
systemDark.addEventListener('change', apply)
window.addEventListener('storage', (event) => {
  if (event.key === THEME_KEY || event.key === null) {
    preference = read()
    apply()
  }
})
apply()

function subscribe(listener) {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

// { preference: 'light' | 'dark' | 'system', theme: 'light' | 'dark' }
export function useTheme() {
  const snapshot = useSyncExternalStore(subscribe, () => `${preference}/${resolve(preference)}`)
  const [chosen, theme] = snapshot.split('/')
  return { preference: chosen, theme }
}
