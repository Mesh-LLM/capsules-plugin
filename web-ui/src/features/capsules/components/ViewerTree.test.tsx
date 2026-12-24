import { render } from '@testing-library/react'
import { TooltipProvider } from '@/components/ui/tooltip'
import { part, slot, tip } from '@action-state-group/capsule-viewer/panes'
import { ViewerTree, styled, tipped } from '@/features/capsules/components/ViewerTree'

describe('ViewerTree', () => {
  it('draws the parts in order, without the hints meant for this page', () => {
    const node = part(
      'p',
      'line',
      { 'data-tone': 'bad', tabindex: '0', 'data-row': 'x' },
      ['a', 'b'],
      slot('control')
    )
    const { container } = render(<ViewerTree node={node} views={{ line: styled('text-bad') }} />)
    expect(container.innerHTML).toBe('<p class="text-bad" tabindex="0" data-row="x">ab</p>')
  })

  it('draws no element or attribute a pane does not use', () => {
    const forged = { tag: 'a', attrs: [['href', 'https://example.invalid']], children: ['x'] }
    const node = part('p', 'line', { href: '#x', style: 'x', onclick: 'x' }, 'ok', forged as never)
    const { container } = render(<ViewerTree node={node} />)
    expect(container.innerHTML).toBe('<p>ok</p>')
  })

  it('puts the page’s control in its slot', () => {
    const { container } = render(
      <ViewerTree node={part('p', 'line', {}, slot('control'))} views={{ 'slot:control': () => <b>go</b> }} />
    )
    expect(container.innerHTML).toBe('<p><b>go</b></p>')
  })

  it('keeps an element the same when a sibling appears before it', () => {
    const tree = (extra: boolean) =>
      part(
        'div',
        'foot',
        {},
        extra && part('p', 'parameters', {}, 'settings'),
        part('p', 'note', { id: extra ? 'status-line' : undefined }, 'why'),
        part('p', 'note', { role: 'status' }, 'why'),
        extra && part('p', 'money-notice', { role: 'alert' }, 'over one cap'),
        part('p', 'money-notice', { role: 'alert' }, 'over another cap'),
        slot('control')
      )
    const views = { 'slot:control': () => <button type="button">go</button> }
    const { rerender, getByRole, getByText } = render(<ViewerTree node={tree(false)} views={views} />)
    const button = getByRole('button')
    const status = getByRole('status')
    const alert = getByText('over another cap')
    button.focus()
    rerender(<ViewerTree node={tree(true)} views={views} />)
    expect(getByRole('button')).toBe(button)
    expect(document.activeElement).toBe(button)
    expect(getByRole('status')).toBe(status)
    expect(getByText('over another cap')).toBe(alert)
  })

  it('keeps a focused chip the same when its state changes', () => {
    const chip = (state: string) =>
      part('div', 'payment', {}, part('span', 'chip', tip({ key: `settlement_state:${state}`, text: state }), state))
    const views = { chip: tipped(({ props, children }) => <span {...props}>{children}</span>) }
    const { rerender, container } = render(
      <TooltipProvider>
        <ViewerTree node={chip('no_settlement_seen')} views={views} />
      </TooltipProvider>
    )
    const before = container.querySelector<HTMLElement>('[tabindex]')!
    before.focus()
    rerender(
      <TooltipProvider>
        <ViewerTree node={chip('settled')} views={views} />
      </TooltipProvider>
    )
    expect(container.querySelector('[tabindex]')).toBe(before)
    expect(document.activeElement).toBe(before)
  })

  it('draws nothing for no tree', () => {
    const { container } = render(<ViewerTree node={null} />)
    expect(container.innerHTML).toBe('')
  })
})
