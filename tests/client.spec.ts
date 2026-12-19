import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { runInNewContext } from 'node:vm'
import * as React from 'react'
import * as ReactJsxRuntime from 'react/jsx-runtime'
import { describe, expect, it } from 'vitest'

interface ClientContextLike {
  readonly locale: {
    register(namespace: string, dicts: Record<string, Record<string, string>>): () => void
    bind(namespace: string): (key: string) => string
  }
  readonly slots: {
    inject(slotName: string, register: () => () => void): () => void
    register(options: Record<string, unknown>, component: unknown): () => void
  }
  effect(factory: () => (() => void) | void, label?: string): () => void
}

interface LoadedModule {
  readonly id: string
  readonly factory: (require: (id: string) => unknown) => {
    readonly inject: readonly string[]
    readonly apply: (ctx: ClientContextLike) => void
  }
}

describe('dsh-auth client bundle', () => {
  it('wraps lib/client.js in __ModuleLoader__.load and registers settings.section and icon slots cleanly', () => {
    const code = readFileSync(join(import.meta.dirname, '..', 'lib', 'client.js'), 'utf8')
    let loaded: LoadedModule | undefined
    const sandbox = {
      window: {
        __ModuleLoader__: {
          load(entry: LoadedModule) {
            loaded = entry
          },
        },
      },
    }
    runInNewContext(code, sandbox, { filename: 'lib/client.js' })
    expect(loaded).toBeDefined()
    expect(loaded?.id).toBe('dsh-auth')

    const exports = loaded!.factory((specifier) => {
      if (specifier === 'react') return React
      if (specifier === 'react/jsx-runtime') return ReactJsxRuntime
      throw new Error(`unexpected require: ${specifier}`)
    })
    expect(exports.inject).toEqual(['slots', 'locale'])

    const locales = new Map<string, Record<string, Record<string, string>>>()
    const registered: Array<{ options: Record<string, unknown>; component: unknown }> = []
    const disposers: Array<() => void> = []

    const ctx: ClientContextLike = {
      locale: {
        register(ns, dicts) {
          locales.set(ns, dicts)
          return () => { locales.delete(ns) }
        },
        bind(ns) {
          return (key) => locales.get(ns)?.zh?.[key] ?? key
        },
      },
      slots: {
        inject(_slotName, register) {
          const dispose = register()
          disposers.push(dispose)
          return dispose
        },
        register(options, component) {
          const entry = { options, component }
          registered.push(entry)
          return () => {
            const idx = registered.indexOf(entry)
            if (idx !== -1) registered.splice(idx, 1)
          }
        },
      },
      effect(factory) {
        const dispose = factory()
        if (dispose) disposers.push(dispose)
        return () => { dispose?.() }
      },
    }

    exports.apply(ctx)
    expect(locales.has('dshAuth')).toBe(true)
    expect(locales.get('dshAuth')?.zh?.navLabel).toBe('远程访问')
    expect(locales.get('dshAuth')?.en?.navLabel).toBe('Remote access')
    expect(registered).toHaveLength(2)

    const section = registered.find(item => item.options.name === 'settings.section')
    const icon = registered.find(item => item.options.name === 'settings.section.icon')
    expect(section?.options.id).toBe('dsh-auth')
    expect(section?.options.locale).toBe('dshAuth')
    expect((section?.options.label as () => string)()).toBe('远程访问')
    expect(icon?.options.id).toBe('dsh-auth')

    const iconEl = (icon!.component as (props: { size: number; active: boolean }) => React.ReactElement)({ size: 16, active: true })
    expect(iconEl.type).toBe('svg')

    for (const dispose of disposers) dispose()
    expect(locales.size).toBe(0)
    expect(registered).toHaveLength(0)
  })
})
