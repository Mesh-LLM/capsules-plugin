// Draws a tree from the shared viewer's pane modules
// (`@action-state-group/capsule-viewer/panes`) with React. The module decides
// which elements there are and in what order; this page gives each part its
// look, its hover explanation and its controls.
import { createElement, Fragment, type ReactElement, type ReactNode } from 'react'
import type { PaneNode } from '@action-state-group/capsule-viewer/panes'
import { HoverChip } from '@/features/capsules/components/HoverChip'

export type PanePart = {
  tag: string
  /** Every attribute the module set, the page's hints included. */
  attrs: Readonly<Record<string, string>>
  /** The attributes that belong in the document, as React props. */
  props: Record<string, string>
  children: ReactNode[]
}

/** Keyed by `data-part`, or `slot:<name>` for a place the page fills. */
export type PaneViews = Readonly<Record<string, (part: PanePart) => ReactNode>>

const HINTS = new Set(['data-part', 'data-tone', 'data-tip', 'data-tip-key', 'data-dot', 'data-slot', 'data-records', 'data-answer', 'data-chip', 'data-highlighted'])
// A pane's inputs can carry text read from a signed record, and the module
// takes an object with a `tag` for an element. Draw only what its panes use, so
// nothing that slips through can become a link, a script or an outside request.
const TAGS = new Set(['button', 'dd', 'div', 'dl', 'dt', 'h2', 'h3', 'li', 'p', 'pre', 'section', 'span', 'time', 'ul'])
const ATTRIBUTE = /^(data-[a-z-]+|aria-[a-z]+|role|id|title|tabindex|datetime|type)$/

const REACT_NAMES: Record<string, string> = { tabindex: 'tabIndex', datetime: 'dateTime' }

const attrsOf = (node: PaneNode): Record<string, string> => Object.fromEntries(node.attrs ?? [])

/** What keeps an element the same one across renders: the module leaves an
 *  absent element out, so a sibling's place says nothing about which it is. */
const IDENTITY = ['data-part', 'data-slot', 'data-tip-key', 'data-testid', 'id', 'role', 'aria-label', 'title', 'data-check-group', 'data-check-line']

function identity(node: PaneNode): string {
  const attrs = attrsOf(node)
  // A tip key ends with the state it explains, which changes under the reader's focus.
  const named = IDENTITY.map((attr) =>
    attr === 'data-tip-key' ? (attrs[attr] ?? '').replace(/:[^:]*$/, '') : (attrs[attr] ?? '')
  )
  // Alerts that share a part differ only by what they say.
  if (attrs['data-part'] === 'money-notice') named.push(...(node.children ?? []).map(String))
  return JSON.stringify(named)
}

function drawAll(children: readonly (PaneNode | string)[], views: PaneViews): ReactNode[] {
  const seen = new Map<string, number>()
  return children.map((child) => {
    if (typeof child === 'string') return child
    const name = identity(child)
    const nth = seen.get(name) ?? 0
    seen.set(name, nth + 1)
    return draw(child, views, `${name}${nth}`)
  })
}

function draw(node: PaneNode, views: PaneViews, key: string): ReactNode {
  const attrs = attrsOf(node)
  const name = attrs['data-part'] === 'slot' ? `slot:${attrs['data-slot']}` : attrs['data-part']
  if (!TAGS.has(node.tag)) return null
  const view = views[name]
  const props = Object.fromEntries(
    Object.entries(attrs)
      .filter(([attr]) => !HINTS.has(attr) && ATTRIBUTE.test(attr))
      .map(([attr, value]) => [REACT_NAMES[attr] ?? attr, value])
  )
  const children = drawAll(node.children ?? [], views)
  if (view) return <Fragment key={key}>{view({ tag: node.tag, attrs, props, children })}</Fragment>
  // A slot the page does not fill draws nothing.
  if (attrs['data-part'] === 'slot') return null
  return createElement(node.tag, { ...props, key }, ...children)
}

export function ViewerTree({ node, views = {} }: { node: PaneNode | readonly PaneNode[] | null; views?: PaneViews }) {
  if (node === null) return null
  const nodes = Array.isArray(node) ? (node as readonly PaneNode[]) : [node as PaneNode]
  return <>{drawAll(nodes, views)}</>
}

/** A part drawn as its own tag with the page's classes. */
export const styled =
  (className: string) =>
  ({ tag, props, children }: PanePart): ReactNode =>
    createElement(tag, { className, ...props }, ...children)

/** A part whose hover explanation the page shows: the part is the trigger. */
export const tipped =
  (view: (part: PanePart) => ReactNode) =>
  (part: PanePart): ReactNode => (
    <HoverChip census={part.attrs['data-tip-key']} label={part.attrs['data-tip']}>
      {view(part) as ReactElement<{ 'aria-describedby'?: string; tabIndex?: number }>}
    </HoverChip>
  )
