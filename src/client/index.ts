import type { ComponentType } from 'react'
import { AuthSectionIcon, type AuthSectionIconProps } from './AuthSectionIcon.tsx'
import { AuthSettingsSection, type AuthSettingsSectionProps } from './AuthSettingsSection.tsx'
import { AUTH_NS, en, zh, type AuthLocaleKey } from './locales.ts'

export { AUTH_NS, AuthSectionIcon, AuthSettingsSection }
export type { AuthLocaleKey, AuthSectionIconProps, AuthSettingsSectionProps }

/** Minimal browser Context surface consumed from DSH 0.3 client runtime. */
export interface ClientContextLike {
  readonly locale: {
    register(namespace: string, dicts: Record<string, Record<string, string>>): () => void
    bind(namespace: string): (key: AuthLocaleKey) => string
  }
  readonly slots: {
    inject(slotName: string, register: () => () => void): () => void
    register(options: Record<string, unknown>, component: ComponentType<any>): () => void
  }
  effect(factory: () => (() => void) | void, label?: string): () => void
}

/** Browser plugin service dependencies. */
export const inject = ['slots', 'locale'] as const

const SECTION_ID = 'dsh-auth'
const SECTION_ORDER = 900

/**
 * Register the remote access settings section and native navigation icon in DSH 0.3.
 * @param ctx - Browser plugin context providing `slots` and `locale`.
 */
export function apply(ctx: ClientContextLike): void {
  ctx.effect(() => ctx.locale.register(AUTH_NS, { zh, en }), 'dsh-auth: locales')
  const t = ctx.locale.bind(AUTH_NS)
  ctx.slots.inject('settings.section', () => ctx.slots.register({
    name: 'settings.section',
    id: SECTION_ID,
    order: SECTION_ORDER,
    locale: AUTH_NS,
    label: () => t('navLabel'),
  }, AuthSettingsSection))
  ctx.slots.inject('settings.section.icon', () => ctx.slots.register({
    name: 'settings.section.icon',
    id: SECTION_ID,
  }, AuthSectionIcon))
}
