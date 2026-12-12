import { describe, expect, it } from 'vitest'
import { NO_PEER_NAMES, peerName, peerNameIndex, peerNote, peerShortId, resolveRowPeer } from '@/features/capsules/lib/peer-names'

const FULL = 'e7c7916261' + 'a'.repeat(54)

describe('one label per peer: the short id; the hostname is a note (#390)', () => {
  const index = peerNameIndex({
    peers: [
      { id: 'e7c7916261', hostname: 'Ethans-Mac-Mini.local' },
      { id: '16b1362a8e', hostname: '' },
      { id: '0123456789', node_id: '0123456789' + 'f'.repeat(54), hostname: 'studio' },
      { id: 'abcdefabcd', hostname: 'abcdefabcd' }
    ]
  })

  it('names a peer by its short id, whatever form the id came in and whether or not it has a hostname', () => {
    expect(peerName(FULL, index)).toBe('e7c7916261')
    expect(peerName('node:e7c7916261aabbcc', index)).toBe('e7c7916261')
    expect(peerName('E7C7916261', index)).toBe('e7c7916261')
    expect(peerName('node:16b1362a8ebf0011', index)).toBe('16b1362a8e')
    expect(peerName(FULL, NO_PEER_NAMES)).toBe('e7c7916261')
    expect(peerName('0123456789' + 'f'.repeat(54), index)).toBe('0123456789')
  })

  it('puts the hostname and the full node id in a note, each labelled by what it is', () => {
    expect(peerNote(FULL, index)).toBe(`Host name (as that node reports it): Ethans-Mac-Mini · Node id: ${FULL}`)
    expect(peerNote('node:16b1362a8ebf0011', index)).toBe('Node id: 16b1362a8ebf0011')
    expect(peerNote('abcdefabcd', index)).toBeUndefined()
  })

  it('resolves a shorter hex prefix only when one known node matches it', () => {
    expect(peerName('e7c79162', index)).toBe('e7c7916261')
    expect(peerName('ffffffff', index)).toBe('ffffffff')
  })

  it('leaves an id that is not a node id as given', () => {
    expect(peerShortId('node:node-b')).toBeNull()
    expect(peerName('node:node-b', index)).toBe('node:node-b')
    expect(peerName('peer-1', index)).toBe('peer-1')
  })

  it('reads a status with no peers as no names', () => {
    expect(peerNameIndex(undefined).size).toBe(0)
    expect(peerNameIndex({ peers: null }).size).toBe(0)
  })
})

describe('the one node a row names', () => {
  const NODE = 'e7c7916261' + 'd'.repeat(54)
  const ASKED = 'c'.repeat(64)

  it('a key: label resolves to the node our record names first: a held record from another sender never renames the row', () => {
    expect(resolveRowPeer({ askPeer: ASKED, counterparty: 'key:63fd6be86ed33725', receivedFrom: NODE })).toBe(ASKED)
  })

  it('then to the node their held record came from, then to the node Pane B joins to the key', () => {
    expect(resolveRowPeer({ askPeer: null, counterparty: 'key:63fd6be86ed33725', receivedFrom: NODE, keyNodeId: ASKED })).toBe(NODE)
    expect(resolveRowPeer({ askPeer: null, counterparty: 'key:63fd6be86ed33725', keyNodeId: NODE })).toBe(NODE)
  })

  it('keeps the key label only when no node id is known; a non-node received_from is no node', () => {
    expect(resolveRowPeer({ askPeer: null, counterparty: 'key:63fd6be86ed33725', receivedFrom: 'endpoint-node-a' })).toBe(
      'key:63fd6be86ed33725'
    )
  })

  it('a node label: our record’s node first, then the label', () => {
    expect(resolveRowPeer({ askPeer: ASKED, counterparty: 'node:16b1362a8ebf0011' })).toBe(ASKED)
    expect(resolveRowPeer({ askPeer: null, counterparty: 'node:16b1362a8ebf0011' })).toBe('node:16b1362a8ebf0011')
    expect(resolveRowPeer({ askPeer: null, counterparty: null })).toBeNull()
  })

  it('so the two sources that used to differ now name the same, named once', () => {
    const index = new Map([['e7c7916261', 'Ethans-Mac-Mini']])
    const peer = resolveRowPeer({ askPeer: null, counterparty: 'key:63fd6be86ed33725', receivedFrom: NODE })
    expect(peerName(peer ?? '', index)).toBe('e7c7916261')
  })
})

