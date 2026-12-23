// What a pane snapshot keeps (#733): the drawn markup, one element or text a
// line, made the same on every run. React and Radix number ids by render order,
// so each is renamed by first appearance. `volatile` holds text that follows the
// reader's locale, formatted by the caller as the pane formats it; every other
// text stays as drawn.
const GENERATED_ID = /(?:radix-)?(?::r[0-9a-z]+:|«r[0-9a-z]+»|_r_[0-9a-z]+_)/g

export function paneSnapshot(root: Element, volatile: readonly string[] = []): string {
  const copy = root.cloneNode(true) as Element
  const names = new Map<string, string>()
  const rename = (value: string) =>
    value.replace(GENERATED_ID, (id) => {
      if (!names.has(id)) names.set(id, `id-${names.size + 1}`)
      return names.get(id)!
    })
  for (const element of [copy, ...copy.querySelectorAll('*')]) {
    for (const attribute of [...element.attributes]) attribute.value = rename(attribute.value)
  }
  const walker = copy.ownerDocument.createTreeWalker(copy, NodeFilter.SHOW_TEXT)
  for (let text = walker.nextNode(); text; text = walker.nextNode()) {
    for (const piece of volatile) text.nodeValue = text.nodeValue!.replaceAll(piece, '(locale time)')
  }
  return outline(copy, '')
}

function outline(node: Node, indent: string): string {
  if (!(node instanceof Element)) return `${indent}${JSON.stringify(node.nodeValue)}`
  const attributes = [...node.attributes].map((a) => ` ${a.name}=${JSON.stringify(a.value)}`).sort()
  const line = `${indent}${node.tagName.toLowerCase()}${attributes.join('')}`
  return [line, ...[...node.childNodes].map((child) => outline(child, `${indent} `))].join('\n')
}
