import type { ConnectionLike, PeerScope } from './host-types.ts'

/**
 * Owns the shared `owner` Peer granted to authenticated remote sessions.
 * Disposing it tears down every active remote WebSocket immediately.
 */
export class RemotePeerPool {
  private peer: PeerScope | undefined
  private readonly createPeer: () => PeerScope
  private readonly onError: (error: unknown) => void

  /**
   * @param connection - Host connection service used to mint owner Peers.
   * @param onError - Callback invoked if creating or disposing a Peer throws.
   */
  constructor(connection: ConnectionLike, onError: (error: unknown) => void) {
    this.createPeer = () => connection.createPeer({ principal: { kind: 'owner' } })
    this.onError = onError
  }

  /** Return the live owner Peer, recreating it if missing or already aborted. */
  current(): PeerScope | undefined {
    if (this.peer?.signal.aborted === true) {
      this.peer = undefined
    }
    if (this.peer !== undefined) return this.peer
    try {
      this.peer = this.createPeer()
      return this.peer
    } catch (error) {
      this.onError(error)
      return undefined
    }
  }

  /** Dispose the active remote Peer so connected WebSockets close immediately. */
  async revokeAll(): Promise<void> {
    const active = this.peer
    this.peer = undefined
    if (active === undefined) return
    try {
      await active.dispose()
    } catch (error) {
      this.onError(error)
    }
  }
}
