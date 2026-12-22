// The "Your records" panel's keys (#695): the Ed25519 identity key beside every
// ML-DSA record key the node holds, and nothing claimed about which signs now.
import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { YourRecordsDialog } from '@/features/capsules/components/YourRecordsDialog'
import type { RecordsStatus } from '@/features/capsules/api/recordsClient'
import type { RecordKey } from '@/features/capsules/lib/producer-signature'

const id65 = 'a'.repeat(64)
const id87 = 'b'.repeat(64)
const key65: RecordKey = { alg: 'ML-DSA-65', public_key: 'c0', key_ids: [id65] }
const key87: RecordKey = { alg: 'ML-DSA-87', public_key: 'c1', key_ids: [id87, 'd'.repeat(96)] }
const status = (signing_key_id?: string) => ({ records_path: '/d', signing_key_id }) as RecordsStatus

function open(props: { status: RecordsStatus | null; recordKeys?: readonly RecordKey[]; recordKeysProblem?: string | null; exportNotice?: string | null }) {
  render(
    <YourRecordsDialog
      checkpointNoLaterThan={null}
      coveredRecords={null}
      onExport={vi.fn()}
      onOpenChange={vi.fn()}
      open
      recordCount={3}
      sample={false}
      {...props}
    />
  )
}

describe('YourRecordsDialog keys', () => {
  it('a node with no ML-DSA key shows today’s Signing key row and no record keys', () => {
    open({ status: status('5f51dfeada3e') })
    expect(screen.getByText('Signing key')).toBeInTheDocument()
    expect(screen.getByTestId('your-records-signing-key')).toHaveTextContent('5f51dfeada3e')
    expect(screen.queryByTestId('your-records-record-keys')).not.toBeInTheDocument()
  })

  it('names the Ed25519 identity key and the ML-DSA-65 record key by its id', () => {
    open({ status: status('5f51dfeada3e'), recordKeys: [key65] })
    expect(screen.getByText('Identity key')).toBeInTheDocument()
    expect(screen.getByText('Record key')).toBeInTheDocument()
    expect(screen.getByTestId('your-records-signing-key')).toHaveTextContent('5f51dfeada3e')
    expect(screen.getByTestId('your-records-record-keys')).toHaveTextContent(`ML-DSA-65 ${id65}`)
  })

  it('lists every key it holds, an ML-DSA-87 key by both ids a record may carry', () => {
    open({ status: status('5f51dfeada3e'), recordKeys: [key65, key87] })
    expect(screen.getByText('Record keys')).toBeInTheDocument()
    const keys = screen.getByTestId('your-records-record-keys')
    expect(keys).toHaveTextContent(`ML-DSA-65 ${id65}`)
    expect(keys).toHaveTextContent(`ML-DSA-87 ${id87} or ${'d'.repeat(96)}`)
  })

  it('shows the ML-DSA keys even when the node did not say its Ed25519 key', () => {
    open({ status: status(undefined), recordKeys: [key65] })
    expect(screen.queryByTestId('your-records-signing-key')).not.toBeInTheDocument()
    expect(screen.getByTestId('your-records-record-keys')).toHaveTextContent(`ML-DSA-65 ${id65}`)
  })

  it('does not say which key signs new records', () => {
    open({ status: status('5f51dfeada3e'), recordKeys: [key65] })
    expect(screen.getByTestId('your-records-facts').textContent).not.toMatch(/currently|signs new|active/i)
  })

  it('says why the keys are not listed rather than showing only the Ed25519 key', () => {
    open({ status: status('5f51dfeada3e'), recordKeysProblem: 'This node’s ML-DSA keys could not be read.' })
    expect(screen.getByTestId('your-records-record-keys-problem')).toHaveTextContent('could not be read')
    expect(screen.queryByTestId('your-records-record-keys')).not.toBeInTheDocument()
  })

  it('says the keys are being read, not only the Ed25519 key, while they load', () => {
    open({ status: status('5f51dfeada3e'), recordKeysProblem: 'Reading this node’s ML-DSA keys…' })
    expect(screen.getByText('Identity key')).toBeInTheDocument()
    expect(screen.getByTestId('your-records-record-keys-problem')).toHaveTextContent('Reading')
  })

  it('says why an export wrote no file', () => {
    open({ status: status('5f51dfeada3e'), exportNotice: 'The evidence file was not saved: reason.' })
    expect(screen.getByTestId('your-records-export-notice')).toHaveTextContent('not saved')
  })
})
