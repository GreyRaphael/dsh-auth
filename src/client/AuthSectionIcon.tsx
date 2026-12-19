import type { ReactElement } from 'react'

/** Props supplied by DSH `settings.section.icon`. */
export interface AuthSectionIconProps {
  readonly size?: number
  readonly active?: boolean
}

/**
 * Minimal 16px shield-lock stroke icon for the settings navigation row.
 * @param props - Icon edge length in pixels and active highlight state.
 * @returns Inline SVG element using currentColor.
 */
export function AuthSectionIcon({ size = 16, active = false }: AuthSectionIconProps): ReactElement {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth={active ? 1.5 : 1.3}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M8 1.75L13 3.75V7.6C13 10.95 10.85 13.3 8 14.35C5.15 13.3 3 10.95 3 7.6V3.75L8 1.75Z" />
      <rect x="6" y="7.5" width="4" height="3.1" rx="0.8" />
      <path d="M6.8 7.5V6.4a1.2 1.2 0 1 1 2.4 0v1.1" />
    </svg>
  )
}
