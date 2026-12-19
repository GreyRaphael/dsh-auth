import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Duplex } from 'node:stream'
import type {} from '@deepseek-ai/cordis'
import type { HeaderBag } from './session.ts'

/** Minimal Peer handle returned by `connection.createPeer()`. */
export interface PeerScope {
  readonly id: string
  readonly signal: AbortSignal
  dispose(): Promise<void>
}

/** Request facts inspected by `connection.authentication` and `connection.admit()`. */
export interface AuthRequestFacts {
  readonly headers: HeaderBag
  readonly signal?: AbortSignal | undefined
  readonly socket?: { readonly destroyed: boolean } | undefined
  readonly method?: string | undefined
  readonly url?: string | undefined
}

/** Authentication verifier registered with `connection.authentication`. */
export interface AuthenticationProvider {
  authenticate(request: AuthRequestFacts): PeerScope | undefined
}

/** Admission decision returned by `connection.admit()`. */
export type PeerAdmission =
  | { readonly peer: PeerScope }
  | { readonly rejection: 401 | 403 | 503 }

/** Minimal route registration contract exposed by DSH 0.3 `webServer`. */
export interface WebRoute {
  readonly kind: 'exact' | 'prefix'
  readonly path: string
  readonly auth?: 'anonymous' | 'required' | 'deny'
  handler(req: IncomingMessage, res: ServerResponse, peer?: PeerScope): void | Promise<void>
}

/** Minimal DSH 0.3 `webServer` service interface consumed by dsh-auth. */
export interface WebServerLike {
  readonly protocol: 'http:' | 'https:'
  register(route: WebRoute): () => void
}

/** Minimal DSH 0.3 `connection` service interface consumed by dsh-auth. */
export interface ConnectionLike {
  readonly allowsRemoteAuthorities: boolean
  admit(request: AuthRequestFacts): PeerAdmission
  createPeer(options: { readonly principal: { readonly kind: 'owner' } }): PeerScope
}

/** Minimal DSH 0.3 `connection.authentication` service interface consumed by dsh-auth. */
export interface ConnectionAuthenticationLike {
  register(provider: AuthenticationProvider): () => Promise<void>
}

declare module '@deepseek-ai/cordis' {
  interface Context {
    webServer: WebServerLike
    connection: ConnectionLike
    'connection.authentication': ConnectionAuthenticationLike
  }

  interface Events {
    'webserver/request'(
      request: IncomingMessage,
      response: ServerResponse,
      next: () => Promise<void>,
    ): Promise<void>
    'webserver/upgrade'(
      request: IncomingMessage,
      socket: Duplex,
      head: Buffer,
      peer: PeerScope | undefined,
      next: () => Promise<void>,
    ): Promise<void>
  }
}
