// 测试引导：提供最小 localStorage 与跨窗口 storage 事件 polyfill，再加载打包后的场景脚本。
const storage = new Map()
const storageListeners = new Set()
globalThis.localStorage = {
  getItem: (key) => (storage.has(key) ? storage.get(key) : null),
  setItem: (key, value) => {
    const oldValue = storage.has(key) ? storage.get(key) : null
    storage.set(key, String(value))
    for (const listener of storageListeners) {
      listener({ key, oldValue, newValue: String(value) })
    }
  },
  removeItem: (key) => {
    const oldValue = storage.has(key) ? storage.get(key) : null
    storage.delete(key)
    for (const listener of storageListeners) {
      listener({ key, oldValue, newValue: null })
    }
  },
  clear: () => storage.clear(),
}
globalThis.addEventListener = (type, handler) => {
  if (type === 'storage') storageListeners.add(handler)
}
globalThis.removeEventListener = (type, handler) => {
  if (type === 'storage') storageListeners.delete(handler)
}
// 生产代码面向浏览器，统一通过 window 访问 localStorage / storage 事件
globalThis.window = globalThis
await import('./verify-review.bundle.js')
